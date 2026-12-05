package main

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"testing"
	"time"
)

func TestPython71DifferentialVectors(t *testing.T) {
	var corpus struct {
		Reference string `json:"reference_sha256"`
		Encoding  []struct {
			Username, Mode, Expected string
			Seconds                  int
			Valid                    bool
		}
		Config []struct {
			Name            string
			Input, Expected M
		}
		Quoting []struct{ Value, Expected string }
	}
	data, err := os.ReadFile("testdata/srunfusion-parity.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &corpus); err != nil {
		t.Fatal(err)
	}
	if corpus.Reference != "357762e06aff315f4af58cf115cc15e2594173c8356d811c9e8eba3a308362bf" {
		t.Fatal("Python baseline changed; review and regenerate vectors")
	}
	for _, row := range corpus.Encoding {
		now := time.Date(2026, 11, 10, row.Seconds/3600, row.Seconds/60%60, row.Seconds%60, 0, time.UTC)
		got, e := EncodeUsername(row.Username, row.Mode, now)
		if (e == nil) != row.Valid || (e == nil && hex.EncodeToString(got) != row.Expected) {
			t.Errorf("encoding parity: %s time=%d account=%q", row.Mode, row.Seconds, row.Username)
		}
	}
	for _, row := range corpus.Config {
		b, _ := json.Marshal(row.Input)
		var c Config
		if e := json.Unmarshal(b, &c); e != nil {
			t.Errorf("%s: %v", row.Name, e)
			continue
		}
		if e := ValidateConfig(&c); e != nil {
			t.Errorf("%s: %v", row.Name, e)
			continue
		}
		b, _ = json.Marshal(c)
		var got M
		_ = json.Unmarshal(b, &got)
		// Absence and an empty optional remark have the same user behavior.
		for _, v := range []M{got, row.Expected} {
			for _, p := range objectList(v["profiles"]) {
				if text(p, "alias", "") == "" {
					delete(p, "alias")
				}
			}
		}
		if !reflect.DeepEqual(got, row.Expected) {
			t.Errorf("%s: configuration normalization differs", row.Name)
		}
	}
	for _, row := range corpus.Quoting {
		b, _ := hex.DecodeString(row.Value)
		if got := pppQuote(b); got != row.Expected {
			t.Errorf("PPP quoting differs for byte %s", row.Value)
		}
	}
}
