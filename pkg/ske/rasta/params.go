package rasta

const RastaSchemeID = "Rasta"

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

func (params Parameter) GetModulus() uint64 {
	return 2
}

var (
	// Rasta6Param351 matches the parameter sizes used by pkg/hhe/rtb_ciphers/rasta_ctr.go.
	Rasta6Param351 = Parameter{
		BlockSize: 351,
		KeySize:   351,
		Rounds:    6,
	}
)
