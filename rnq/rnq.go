package rnq

import (
	"fmt"
	"reveal-no-query/pkg/ntl"
	"reveal-no-query/pkg/ske/aes_ctr"
	"reveal-no-query/utils"
)

type RNQ struct {
}

func run() {
	files := map[ntl.FileID]string{
		"f1": "alpha beta",
		"f2": "alpha gamma",
		"f3": "gamma zeta",
		"f4": "beta zeta",
		"f5": "alpha beta",
	}

	// skeParams := hera.Hera5Params2816
	// ske, err := hera.NewHera(skeParams)
	// utils.HandleError(err)

	ske, err := aes_ctr.NewAESCTR(nil)
	utils.HandleError(err)

	client, csp, err := ntl.SetupWithSKE(files, ske)
	//client, csp, err := ntl.Setup(files)
	utils.HandleError(err)

	result, err := ntl.Search(client, csp, "beta")
	utils.HandleError(err)

	if result.FileIDs != nil {
		fmt.Println(result.FileIDs)
		pt, err := ntl.DecryptFile(client, "f1", result.Ciphertexts["f1"])
		utils.HandleError(err)
		fmt.Println(string(pt))
	} else {
		fmt.Println("results are nil")
	}

}
