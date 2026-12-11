package transitions

// authenticator/manage - status, disable, and backup-code lifecycle for an
// already-enrolled (or never-enrolled) user.

import (
	"net/http"
	"strings"

	"github.com/kuetix/engine/engine/domain"
	"github.com/kuetix/engine/engine/domain/interfaces"
	"github.com/kuetix/engine/engine/workflow"
)

type manageTransitions struct {
	workflow.BaseServiceTransition
}

// NewManageTransitions is the DI constructor for the `authenticator/manage`
// class.
func NewManageTransitions() interfaces.ServiceTransitions {
	return &manageTransitions{}
}

// Status reports whether userId has an authenticator enrolled and, if so,
// how many one-time backup codes are left.
func (t *manageTransitions) Status(userId string) (r domain.FlowStepResult) {
	userId = strings.TrimSpace(userId)
	if userId == "" {
		return failResult(http.StatusBadRequest, errRequired("userId"))
	}
	_, found, err := loadSecret(userId)
	if err != nil {
		return failResult(http.StatusInternalServerError, err)
	}
	resp := map[string]interface{}{"enabled": found}
	if found {
		remaining, err := backupCodesRemaining(userId)
		if err != nil {
			return failResult(http.StatusInternalServerError, err)
		}
		resp["backupCodesRemaining"] = remaining
	}
	r.Success = true
	r.StatusCode = http.StatusOK
	r.Response = resp
	return
}

// IsEnabled is a lighter-weight Status for call sites - like a login
// branch - that only need the bool, not the backup-code count.
func (t *manageTransitions) IsEnabled(userId string) (r domain.FlowStepResult) {
	userId = strings.TrimSpace(userId)
	if userId == "" {
		return failResult(http.StatusBadRequest, errRequired("userId"))
	}
	_, found, err := loadSecret(userId)
	if err != nil {
		return failResult(http.StatusInternalServerError, err)
	}
	r.Success = true
	r.StatusCode = http.StatusOK
	r.Response = map[string]interface{}{"enabled": found}
	return
}

// Disable turns the authenticator back off: wipes the secret, backup
// codes, and any pending enrollment. Idempotent.
func (t *manageTransitions) Disable(userId string) (r domain.FlowStepResult) {
	userId = strings.TrimSpace(userId)
	if userId == "" {
		return failResult(http.StatusBadRequest, errRequired("userId"))
	}
	if err := disableUser(userId); err != nil {
		return failResult(http.StatusInternalServerError, err)
	}
	r.Success = true
	r.StatusCode = http.StatusOK
	r.Response = map[string]interface{}{"ok": true}
	return
}

// RegenerateBackupCodes invalidates every existing backup code and mints a
// fresh set - e.g. the user suspects an old one leaked, or used their
// last one. Requires the authenticator to already be enabled.
func (t *manageTransitions) RegenerateBackupCodes(userId string) (r domain.FlowStepResult) {
	userId = strings.TrimSpace(userId)
	if userId == "" {
		return failResult(http.StatusBadRequest, errRequired("userId"))
	}
	_, found, err := loadSecret(userId)
	if err != nil {
		return failResult(http.StatusInternalServerError, err)
	}
	if !found {
		r.Success = true
		r.StatusCode = http.StatusOK
		r.Response = map[string]interface{}{"ok": false, "code": "not_enabled", "error": "authenticator is not enabled"}
		return
	}
	plainCodes, hashedCodes, err := generateBackupCodes(backupCodeCount)
	if err != nil {
		return failResult(http.StatusInternalServerError, err)
	}
	if err := replaceBackupCodes(userId, hashedCodes); err != nil {
		return failResult(http.StatusInternalServerError, err)
	}
	r.Success = true
	r.StatusCode = http.StatusOK
	r.Response = map[string]interface{}{"ok": true, "backupCodes": plainCodes}
	return
}
