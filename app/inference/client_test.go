package inference

import (
	"context"
	"log"
	"testing"
)

func TestPredict(t *testing.T) {
	client := NewClient("http://localhost:8111")

	resp, err := client.Predict(context.Background(), PredictRequest{
		Text: "I've been feeling really sick lately. I've been getting chills and I'm always tired. I have this cough that just won't go away. It's really hard to breathe when I cough and my chest hurts. I've also been coughing up this really gross, rusty phlegm.",
	})

	if err != nil {
		t.Fatalf("Predict failed: %v", err)
	}

	if resp.LabelID == 0 && resp.Disease == "" {
		t.Fatal("expected non-empty prediction")
	}

	if resp.Disease == "" {
		t.Fatal("expected disease name")
	}

	log.Println("Response: [", resp.LabelID, "] --> [", resp.Disease, "]")
}
