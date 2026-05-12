package main

import (
	"log"
	"slices"

	"gitlab.com/nisec/applied-crypto/ntlsse"
)

// TIP <p>To run your code, right-click the code and select <b>Run</b>.</p> <p>Alternatively, click
// the <icon src="AllIcons.Actions.Execute"/> icon in the gutter and select the <b>Run</b> menu item from here.</p>
func main() {
	//TIP <p>Press <shortcut actionId="ShowIntentionActions"/> when your caret is at the underlined text
	// to see how GoLand suggests fixing the warning.</p><p>Alternatively, if available, click the lightbulb to view possible fixes.</p>
	Documents := NTLSSE.CreateRandomDocuments(100, 25, 75)
	SSE := NTLSSE.NewSSE()
	SSE.Setup(Documents)

	ids := SSE.Search(Documents[0].Words[13])
	if !slices.Contains(ids, Documents[0].Identifier) {
		log.Print("Tried to find id: ", Documents[0].Identifier)
		log.Print("In list: ", ids)
		log.Fatal("Searched word return does not contain needed Identifier")
	}
	AddDocument := NTLSSE.CreateRandomDocuments(1, 25, 75)

	SSE.Add(AddDocument[0])
	ids2 := SSE.Search(AddDocument[0].Words[13])
	if !slices.Contains(ids2, AddDocument[0].Identifier) {
		log.Print("Tried to find id: ", AddDocument[0].Identifier)
		log.Print("In list: ", ids2)
		log.Fatal("Search did not return right Identifier after Update")
	}
	document2 := AddDocument[0]
	document2.Identifier = document2.Identifier + "2"
	document3 := AddDocument[0]
	document3.Identifier = document3.Identifier + "3"

	SSE.Add(document2)
	SSE.Add(document3)
	ids2_2 := SSE.Search(AddDocument[0].Words[13])
	if !slices.Contains(ids2_2, AddDocument[0].Identifier) || !slices.Contains(ids2_2, document2.Identifier) || !slices.Contains(ids2_2, document3.Identifier) {
		log.Print("Tried to find ids: ", AddDocument[0].Identifier, ", ", document2.Identifier, ", ", document3.Identifier)
		log.Print("In list: ", ids2)
		log.Fatal("Search did not return right Identifier after Update")
	}

	SSE.Delete(AddDocument[0].Identifier)
	ids3 := SSE.Search(AddDocument[0].Words[13])
	if slices.Contains(ids3, AddDocument[0].Identifier) {
		log.Print("Got Identifiers: ", ids3)
		log.Print("And it contains unwanted: ", AddDocument[0].Identifier)
		log.Fatal("Search contained added document after delete")
	}
	log.Println(ids)
	log.Println(ids2)
	log.Println(ids3)
	NTLSSE.CleanFiles()
}
