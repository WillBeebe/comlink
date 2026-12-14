package mothers

import (
	"encoding/json"
	"errors"
	"github.com/WillBeebe/comlink/internal/handset"
	"os"
)

func ReadExistingProfile(path string) (handset.Config, error) {
	var cfg handset.Config
	st, e := os.Lstat(path)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Size() > 65536 {
		return cfg, errors.New("existing private reserved endpoint profile required")
	}
	raw, e := os.ReadFile(path)
	if e != nil || json.Unmarshal(raw, &cfg) != nil {
		return cfg, errors.New("invalid endpoint profile")
	}
	if _, e = cfg.Identity.Public(); e != nil {
		return cfg, e
	}
	return cfg, nil
}
