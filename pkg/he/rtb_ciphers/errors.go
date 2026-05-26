package rtb_ciphers

import (
	"fmt"
)

func panicOnError(err error, context string) {
	if err != nil {
		panic(fmt.Errorf("%s: %w", context, err))
	}
}
