package rasta

const (
	RastaSchemeID = "Rasta"
	RastaIVSize   = 8
)

type Parameter struct {
	BlockSize int
	KeySize   int
	Rounds    int
}

func (params Parameter) GetBlockSize() int {
	return params.BlockSize
}

func (params Parameter) GetKeySize() int {
	return params.KeySize
}

func (params Parameter) GetRounds() int {
	return params.Rounds
}

var (
	// Rasta6Param351 matches the parameter sizes used by pkg/he/rtb_ciphers/rasta_ctr.go.
	Rasta6Param351 = Parameter{
		BlockSize: 351,
		KeySize:   351,
		Rounds:    6,
	}
)
