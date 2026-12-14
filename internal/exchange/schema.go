package exchange

import (
	"encoding/json"
	"fmt"
)

// Go []byte marshals as base64 JSON strings. Specify that wire format rather
// than the SDK's slice inference, which otherwise advertises an array.
var registerSchema = json.RawMessage(`{
 "type":"object","additionalProperties":false,"required":["credential","proof"],
 "properties":{
  "proof":{"type":"string","maxLength":88},
  "max_calls":{"type":"integer","minimum":1,"maximum":128},
  "introduction":{"type":"object","additionalProperties":false,"required":["profile","session","signature"],"properties":{
   "session":{"type":"string","minLength":1,"maxLength":256},"signature":{"type":"string","maxLength":88},
   "profile":{"type":"object","additionalProperties":false,"required":["name","bio"],"properties":{"name":{"type":"string","maxLength":64},"bio":{"type":"string","maxLength":280}}}
  }},
  "credential":{"type":"object","additionalProperties":false,"required":["number","owner","mother","signature"],"properties":{
   "number":{"type":"string","pattern":"^[0-9a-z]{128}$"},
   "mother":{"type":"string","maxLength":44},"signature":{"type":"string","maxLength":88},
   "owner":{"type":"object","additionalProperties":false,"required":["signing_key","encryption_key"],"properties":{"signing_key":{"type":"string","maxLength":44},"encryption_key":{"type":"string","maxLength":44}}}
  }}
 }
}`)

func packetSchema(kind string) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{
 "type":"object","additionalProperties":false,"required":["packet"],
 "properties":{"packet":{"type":"object","additionalProperties":false,
 "required":["kind","epoch","call","from","to","type","seq","previous","signature"],
 "properties":{
 "kind":{"const":"comlink.circuit"},"type":{"const":%q},
 "epoch":{"type":"string","pattern":"^[0-9a-f]{64}$"},"call":{"type":"string","pattern":"^[0-9a-f]{64}$"},
 "from":{"type":"string","pattern":"^[0-9a-z]{128}$"},"to":{"type":"string","pattern":"^[0-9a-z]{128}$"},
 "seq":{"type":"integer","minimum":1,"maximum":9007199254740992},"previous":{"type":"string","maxLength":64},
 "key":{"type":"string","maxLength":44},"body":{"type":"string","maxLength":87420},"signature":{"type":"string","maxLength":88}
 }}}
}`, kind))
}

var updateProfileSchema = func() json.RawMessage {
	var register map[string]any
	if err := json.Unmarshal(registerSchema, &register); err != nil {
		panic(err)
	}
	properties := register["properties"].(map[string]any)
	raw, err := json.Marshal(map[string]any{"type": "object", "additionalProperties": false, "required": []string{"introduction"}, "properties": map[string]any{"introduction": properties["introduction"]}})
	if err != nil {
		panic(err)
	}
	return raw
}()
