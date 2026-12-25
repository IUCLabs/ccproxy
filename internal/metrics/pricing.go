package metrics

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
)

// Rates are USD per million tokens.
type Rates struct {
	Input        float64
	CacheWrite5m float64
	CacheWrite1h float64
	CacheRead    float64
	Output       float64
}

// Price is a model's rates. When Tier is set, a request whose prompt (input,
// cache read and cache write tokens) exceeds TierAbove is priced at Tier.
type Price struct {
	Rates
	TierAbove int64
	Tier      *Rates
}

// Pricing maps a model label, as Model returns it, to its price.
type Pricing map[string]Price

// DefaultPricing returns Anthropic's published API list prices.
func DefaultPricing() Pricing {
	r := func(in, w5, w1, rd, out float64) Price {
		return Price{Rates: Rates{Input: in, CacheWrite5m: w5, CacheWrite1h: w1, CacheRead: rd, Output: out}}
	}
	haiku55 := r(0.10, 0.125, 0.20, 0.01, 0.50)
	haiku55.TierAbove = 100_000
	haiku55.Tier = &Rates{Input: 0.50, CacheWrite5m: 0.625, CacheWrite1h: 1, CacheRead: 0.05, Output: 2.50}
	return Pricing{
		"claude-fable-5-2":  r(8, 10, 16, 0.20, 40),
		"claude-fable-5-1":  r(10, 12.50, 20, 0.25, 50),
		"claude-fable-5":    r(10, 12.50, 20, 1, 50),
		"claude-opus-5-6":   r(4, 5, 8, 0.20, 20),
		"claude-opus-5-5":   r(4, 5, 8, 0.20, 20),
		"claude-opus-5":     r(5, 6.25, 10, 0.50, 25),
		"claude-opus-4-8":   r(5, 6.25, 10, 0.50, 25),
		"claude-opus-4-7":   r(5, 6.25, 10, 0.50, 25),
		"claude-opus-4-6":   r(5, 6.25, 10, 0.50, 25),
		"claude-opus-4-5":   r(5, 6.25, 10, 0.50, 25),
		"claude-opus-4-1":   r(15, 18.75, 30, 1.50, 75),
		"claude-opus-4":     r(15, 18.75, 30, 1.50, 75),
		"claude-sonnet-5-6": r(2, 2.50, 4, 0.10, 10),
		"claude-sonnet-5-5": r(2, 2.50, 4, 0.10, 10),
		"claude-sonnet-5":   r(2, 2.50, 4, 0.20, 10),
		"claude-sonnet-4-6": r(3, 3.75, 6, 0.30, 15),
		"claude-sonnet-4-5": r(3, 3.75, 6, 0.30, 15),
		"claude-sonnet-4":   r(3, 3.75, 6, 0.30, 15),
		"claude-haiku-5-5":  haiku55,
		"claude-haiku-4-5":  r(1, 1.25, 2, 0.10, 5),
	}
}

// Cost returns the estimated USD cost of u at p.
func (p Price) Cost(u Usage) float64 {
	w1h := max(u.CacheWrite1h, 0)
	total := max(u.CacheCreation, u.CacheWrite5m+w1h)
	w5m := total - w1h
	r := p.Rates
	if p.Tier != nil && u.Input+u.CacheRead+total > p.TierAbove {
		r = *p.Tier
	}
	return (float64(u.Input)*r.Input + float64(w5m)*r.CacheWrite5m + float64(w1h)*r.CacheWrite1h +
		float64(u.CacheRead)*r.CacheRead + float64(u.Output)*r.Output) / 1e6
}

type fileRates struct {
	Input        *float64 `json:"input"`
	CacheWrite5m *float64 `json:"cache_write_5m"`
	CacheWrite1h *float64 `json:"cache_write_1h"`
	CacheRead    *float64 `json:"cache_read"`
	Output       *float64 `json:"output"`
}

type filePrice struct {
	fileRates
	Tier *struct {
		AbovePromptTokens *int64 `json:"above_prompt_tokens"`
		fileRates
	} `json:"tier"`
}

func (f fileRates) rates() (Rates, error) {
	var r Rates
	for _, x := range []struct {
		name string
		src  *float64
		dst  *float64
	}{
		{"input", f.Input, &r.Input}, {"cache_write_5m", f.CacheWrite5m, &r.CacheWrite5m},
		{"cache_write_1h", f.CacheWrite1h, &r.CacheWrite1h}, {"cache_read", f.CacheRead, &r.CacheRead},
		{"output", f.Output, &r.Output},
	} {
		if x.src == nil {
			return r, fmt.Errorf("%s is required", x.name)
		}
		if *x.src < 0 || math.IsInf(*x.src, 0) {
			return r, fmt.Errorf("%s must be a non-negative number", x.name)
		}
		*x.dst = *x.src
	}
	return r, nil
}

// LoadPricing returns DefaultPricing with the entries of the JSON file at
// path added or replaced.
func LoadPricing(path string) (Pricing, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("pricing file: %w", err)
	}
	return ParsePricing(b)
}

// ParsePricing is LoadPricing for the file's contents.
func ParsePricing(b []byte) (Pricing, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var file map[string]filePrice
	if err := dec.Decode(&file); err != nil {
		return nil, fmt.Errorf("pricing file: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("pricing file: trailing data after the JSON object")
	}
	if file == nil {
		return nil, errors.New("pricing file: want a JSON object of model prices")
	}
	p := DefaultPricing()
	models := make([]string, 0, len(file))
	for k := range file {
		models = append(models, k)
	}
	sort.Strings(models)
	for _, model := range models {
		fp := file[model]
		if Model(model) != model || model == Other || model == None {
			return nil, fmt.Errorf("pricing file: model %q: want a normalised model label such as claude-opus-4-8", model)
		}
		r, err := fp.rates()
		if err != nil {
			return nil, fmt.Errorf("pricing file: model %q: %w", model, err)
		}
		price := Price{Rates: r}
		if fp.Tier != nil {
			if fp.Tier.AbovePromptTokens == nil || *fp.Tier.AbovePromptTokens < 0 {
				return nil, fmt.Errorf("pricing file: model %q: tier.above_prompt_tokens must be a non-negative integer", model)
			}
			tr, err := fp.Tier.rates()
			if err != nil {
				return nil, fmt.Errorf("pricing file: model %q: tier.%w", model, err)
			}
			price.TierAbove, price.Tier = *fp.Tier.AbovePromptTokens, &tr
		}
		p[model] = price
	}
	return p, nil
}
