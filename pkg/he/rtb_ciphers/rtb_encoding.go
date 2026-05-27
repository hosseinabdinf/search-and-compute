package rtb_ciphers

import (
	"github.com/tuneinsight/lattigo/v6/core/rlwe"
	"github.com/tuneinsight/lattigo/v6/schemes/ckks"
)

func (rtb *RtBCipher) encryptKeyBits(keySize int, label string) {
	encodeContext := "encode " + label + " key"
	encryptContext := "encrypt " + label + " key"
	if rtb.encoder == nil || rtb.encryptor == nil {
		panic("encoder or encryptor is not initialized")
	}
	rtb.keyEncrypted = make([]*rlwe.Ciphertext, keySize)

	for i := 0; i < keySize; i++ {
		if i >= len(rtb.symmetricKey)*bitsPerByte {
			panic("input symmetric key size is not match!")
		}
		bit := (rtb.symmetricKey[i/bitsPerByte] >> uint(i%bitsPerByte)) & 1
		keys := make([]float64, rtb.params.MaxSlots())
		for j := 0; j < rtb.params.MaxSlots(); j++ {
			keys[j] = float64(bit)
		}
		pt := ckks.NewPlaintext(rtb.params, rtb.totalLevel)
		panicOnError(rtb.encoder.Encode(keys, pt), encodeContext)
		if pt == nil {
			panic("skPlain is nil after encoding")
		}
		ct, err := rtb.encryptor.EncryptNew(pt)
		panicOnError(err, encryptContext)
		rtb.keyEncrypted[i] = ct
	}
	if rtb.keyEncrypted[0] == nil {
		panic("skBitEncrypted is nil after encryption")
	}
}

func (rtb *RtBCipher) encryptInputBits(iv *BitSet, blockSize int, allZeroIn bool, allZeroValue int, label string) {
	encodeContext := "encode " + label + " input"
	encryptContext := "encrypt " + label + " input"
	rtb.inputEncrypted = make([]*rlwe.Ciphertext, blockSize)
	inputData := make([]*BitSet, rtb.params.MaxSlots())
	for i := range inputData {
		inputData[i] = NewBitSet(blockSize)
	}

	for i := range inputData {
		if allZeroIn {
			inputData[i].Set(allZeroValue)
		} else {
			inputData[i].Set(int(ctr(iv, uint64(i+1)).ToULong()))
		}
	}
	for i := 0; i < blockSize; i++ {
		stateBatched := make([]float64, rtb.params.MaxSlots())
		for j := 0; j < rtb.params.MaxSlots(); j++ {
			stateBatched[j] = float64(inputData[j].bits[i])
		}
		pt := ckks.NewPlaintext(rtb.params, rtb.totalLevel)
		panicOnError(rtb.encoder.Encode(stateBatched, pt), encodeContext)
		ct, err := rtb.encryptor.EncryptNew(pt)
		panicOnError(err, encryptContext)
		rtb.inputEncrypted[i] = ct
	}
	if rtb.inputEncrypted[0] == nil {
		panic("input is not stored in aesStruct")
	}
}

func (rtb *RtBCipher) encodeCiphertextBits(ciphertexts []uint8, numBlock, blockSize int, allZeroIn bool, label string) {
	encodeContext := "encode " + label + " ciphertext"
	encryptContext := "encrypt " + label + " ciphertext"
	rtb.EncodedCT = make([]*rlwe.Ciphertext, blockSize)
	slotCount := rtb.params.MaxSlots()
	if numBlock > slotCount {
		panic("ciphertext blocks exceed available CKKS slots")
	}
	if numBlock < slotCount {
		rtb.debugln("data is not full pack, fill with 0...")
	}

	encryptedData := make([]*BitSet, slotCount)
	for i := range encryptedData {
		encryptedData[i] = NewBitSet(blockSize)
	}

	for i := 0; i < numBlock; i++ {
		if allZeroIn {
			encryptedData[i].Set(0)
		} else {
			for k := 0; k < blockSize; k++ {
				ind := i*blockSize + k
				byteIndex := ind / bitsPerByte
				if byteIndex >= len(ciphertexts) {
					break
				}
				bit := (ciphertexts[byteIndex] >> uint(ind%bitsPerByte)) & 1
				encryptedData[i].bits[k] = uint8(bit)
			}
		}
	}
	for i := 0; i < blockSize; i++ {
		data := make([]float64, slotCount)
		for j := 0; j < slotCount; j++ {
			data[j] = float64(encryptedData[j].bits[i])
		}
		pt := ckks.NewPlaintext(rtb.params, rtb.remainingLevel)
		panicOnError(rtb.encoder.Encode(data, pt), encodeContext)
		ct, err := rtb.encryptor.EncryptNew(pt)
		panicOnError(err, encryptContext)
		rtb.EncodedCT[i] = ct
	}

	if rtb.EncodedCT[0] == nil {
		panic("encodeCiphertext is nil")
	}
}
