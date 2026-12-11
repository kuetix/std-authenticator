package transitions

import (
	"fmt"

	"github.com/kuetix/engine/engine/domain"
)

func failResult(status int, err error) (r domain.FlowStepResult) {
	r.Error = err
	r.StatusCode = status
	return
}

func errRequired(field string) error { return fmt.Errorf("%s is required", field) }
