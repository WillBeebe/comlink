package exchange

import "encoding/json"

func (g *Gateway) withIntroduction(raw json.RawMessage, number string) (json.RawMessage, error) {
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	if out["online"] == true {
		g.mu.Lock()
		for _, s := range g.subscribers {
			if s.registered && s.number == number && s.introduction != nil {
				out["introduction"] = s.introduction
				break
			}
		}
		g.mu.Unlock()
	}
	return json.Marshal(out)
}
