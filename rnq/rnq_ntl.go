package rnq

import (
	"fmt"
	"reveal-no-query/pkg/ntl"
	"reveal-no-query/pkg/ske/adapters"
	"reveal-no-query/pkg/ske/pasta"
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

	searchKeyword := "beta"

	// ske, err := aes_ctr.NewAESCTR(nil)
	// utils.HandleError(err)

	//iv := make([]byte, rasta.RastaIVSize)
	//ske, err := rasta.NewRasta(rasta.Rasta6Param351, iv)
	//utils.HandleError(err)

	//skeParams := hera.Hera5Params2816
	//ske, err := hera.NewHera(skeParams)
	//utils.HandleError(err)

	pasta4Params := pasta.Pasta4Param3215
	ske := adapters.NewRTFPastaSKE(pasta4Params)

	client, csp, err := ntl.SetupWithSKE(files, ske)
	//client, csp, err := ntl.Setup(files)
	utils.HandleError(err)

	result, err := ntl.Search(client, csp, ntl.Keyword(searchKeyword))
	utils.HandleError(err)
	printResult(client, searchKeyword, result)

	deleted := ntl.FileID("f5")
	fmt.Println(" -- Delete file:", deleted)
	err = ntl.DeleteFile(client, deleted)
	utils.HandleError(err)

	result, err = ntl.Search(client, csp, ntl.Keyword(searchKeyword))
	utils.HandleError(err)
	printResult(client, searchKeyword, result)

	err = ntl.AddFile(client, csp, "f6", "meta")
	utils.HandleError(err)
	result, err = ntl.Search(client, csp, "meta")
	printResult(client, "meta", result)

	addToken, err := ntl.CreateAddToken(client, "f7", []byte("meta"), ntl.StringKeywords(ntl.ExtractKeywordsFromFile("meta")))
	utils.HandleError(err)
	err = ntl.ApplyUpdateToken(client, csp, addToken)
	utils.HandleError(err)

	// for _, nof := range client.NoFiles {
	// 	fmt.Println("NoFiles: ", nof)
	// }

	// for _, dic := range csp.Dict {
	// 	fmt.Println("Dict: ", dic)
	// }

	// for _, cipher := range csp.Ciphertexts {
	// 	fmt.Println("Ciphertexts: ", cipher)
	// }
}

func printResult(client *ntl.ClientState, keyword string, result *ntl.SearchResult) {
	fmt.Println("| Search results for keyword [", keyword, "]:")
	if result.FileIDs != nil {
		for _, fileId := range result.FileIDs {
			pt, err := ntl.DecryptFile(client, fileId, result.Ciphertexts[fileId])
			utils.HandleError(err)
			fmt.Println("|-> File [", fileId, "]: {", string(pt), "}")
		}
	} else {
		fmt.Println("results are nil")
	}
}
