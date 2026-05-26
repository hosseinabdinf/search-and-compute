package rnq

import (
	"fmt"
	"reveal-no-query/pkg/ntl"
	"reveal-no-query/pkg/ske/hera"
	"reveal-no-query/utils"
)

type RNQ struct {
}

func (rnq RNQ) Setup() {

}

func run() {
	files := map[ntl.FileID]string{
		"f1": "alpha beta",
		"f2": "alpha gamma",
	}

	skeParams := hera.Hera5Params2816
	ske, err := hera.NewHera(skeParams)
	utils.HandleError(err)

	client, csp, err := ntl.SetupWithSKE(files, ske)

	result, err := ntl.Search(client, csp, "alpha")

	pt, err := ntl.DecryptFile(client, "f1", result.Ciphertexts["f1"])

	fmt.Println(string(pt))

}
