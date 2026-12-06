package filestore

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/gatework/firemon"
)

// EncodeModel encodes parsed configuration, native source and the effective
// service book together so an archive can bind the exact bytes by digest.
func EncodeModel(cfg *firemon.Config, book firemon.ServiceBook) ([]byte, error) {
	if cfg == nil {
		return nil, errors.New("filestore: missing parsed configuration")
	}
	data, err := json.Marshal(storedConfig{Config: *cfg, ServiceBook: book, RuleSourceVersion: ruleSourceVersion})
	if err != nil {
		return nil, fmt.Errorf("encoding firewall model: %w", err)
	}
	return data, nil
}

// DecodeModel restores a model encoded by EncodeModel, including its schedule
// location. The archive owner verifies the digest and model version before use.
func DecodeModel(body []byte) (*firemon.Config, firemon.ServiceBook, error) {
	var data storedConfig
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, nil, fmt.Errorf("decoding firewall model: %w", err)
	}
	if data.RuleSourceVersion != ruleSourceVersion {
		return nil, nil, ErrStale
	}
	if err := restoreZone(&data.Config); err != nil {
		return nil, nil, err
	}
	return &data.Config, data.ServiceBook, nil
}

// DecodeParserInputs reads the schedule timezone and service definitions
// retained by older writers without decoding their policy model.
func DecodeParserInputs(body []byte) (string, firemon.ServiceBook, error) {
	var old struct {
		TimeZone    string              `json:"time_zone"`
		Services    []firemon.Service   `json:"services"`
		ServiceBook firemon.ServiceBook `json:"predefined_services"`
	}
	if err := json.Unmarshal(body, &old); err != nil {
		return "", nil, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	return old.TimeZone, collectedServices(old.ServiceBook, old.Services), nil
}
