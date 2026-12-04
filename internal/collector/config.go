package collector

import "errors"

const defaultEventsDays = 90

// Config is the collector's configuration from epack.yaml. The SDK reads
// the level key itself, through componentsdk.CollectorContext.Level.
type Config struct {
	AccountID  string
	EventsDays int
}

// ParseConfig reads Config from the collector's config. The SDK has already
// checked the config against docs/schema/config.json, so a config that
// reaches it matches. A missing or malformed field is still an error, which
// Run reports as a config error (exit 2).
func ParseConfig(raw map[string]any) (Config, error) {
	accountID, ok := raw["account_id"].(string)
	if !ok || accountID == "" {
		return Config{}, errors.New("account_id must be a non-empty string")
	}
	cfg := Config{AccountID: accountID, EventsDays: defaultEventsDays}
	switch days := raw["events_days"].(type) {
	case nil:
	case int:
		cfg.EventsDays = days
	case float64:
		cfg.EventsDays = int(days)
		if float64(cfg.EventsDays) != days {
			return Config{}, errors.New("events_days must be a whole number of days")
		}
	default:
		return Config{}, errors.New("events_days must be a whole number of days")
	}
	if cfg.EventsDays < 1 {
		return Config{}, errors.New("events_days must be at least 1")
	}
	return cfg, nil
}
