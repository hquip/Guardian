package offline

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
	"unicode/utf16"

	"guardian/collector/shared"
	"guardian/model"
)

func registryRunValues(data []byte, source string) (items []model.PersistenceItem, commands []string, supported bool, err error) {
	lines := strings.Split(string(data), "\n")
	var key, pending string
	invalid := false
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if pending != "" && strings.HasPrefix(line, "[") {
			invalid, pending = true, ""
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			key = line[1 : len(line)-1]
			if !registryRunKey(key) {
				key = ""
			} else {
				supported = true
			}
			continue
		}
		if key == "" || line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		line = pending + line
		if rest, more := strings.CutSuffix(line, `\`); more {
			pending = rest
			continue
		}
		pending = ""
		name, rest, ok := registryQuoted(line)
		if strings.HasPrefix(line, "@=") {
			name, rest, ok = "(Default)", line[1:], true
		}
		value, assigned := strings.CutPrefix(strings.TrimSpace(rest), "=")
		if !ok || !assigned {
			invalid = true
			continue
		}
		value = strings.TrimSpace(value)
		command, tail, ok := registryQuoted(value)
		if !ok {
			if encoded, expand := strings.CutPrefix(strings.ToLower(value), "hex(2):"); expand {
				b, decodeErr := hex.DecodeString(strings.Join(strings.Split(encoded, ","), ""))
				if decodeErr == nil && len(b)%2 == 0 {
					words := make([]uint16, len(b)/2)
					for i := range words {
						words[i] = binary.LittleEndian.Uint16(b[2*i:])
					}
					command, ok = strings.TrimRight(string(utf16.Decode(words)), "\x00"), true
				}
			} else if value == "-" || strings.HasPrefix(value, "dword:") || strings.HasPrefix(value, "hex") {
				continue
			}
		}
		if !ok || strings.TrimSpace(tail) != "" {
			invalid = true
			continue
		}
		if command == "" {
			continue
		}
		commands = append(commands, command)
		item := shared.NewPersistItem("注册表自启", name, command, source+":"+key, "")
		item.Command = shared.RedactCloudMetadataCommand(item.Command)
		items = append(items, item)
	}
	if invalid || pending != "" {
		err = errors.New("one or more Run registry values could not be decoded")
	}
	return
}

func registryRunKey(key string) bool {
	root, subkey, ok := strings.Cut(strings.ToLower(key), `\`)
	if !ok || (root != "hkey_current_user" && root != "hkey_local_machine") {
		return false
	}
	subkey = strings.Replace(subkey, `software\wow6432node\`, `software\`, 1)
	return subkey == `software\microsoft\windows\currentversion\run` ||
		subkey == `software\microsoft\windows\currentversion\runonce`
}

func registryQuoted(s string) (value, rest string, ok bool) {
	if !strings.HasPrefix(s, `"`) {
		return "", "", false
	}
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		switch {
		case s[i] == '"':
			return b.String(), s[i+1:], true
		case s[i] == '\\' && i+1 < len(s) && (s[i+1] == '\\' || s[i+1] == '"'):
			i++
		}
		b.WriteByte(s[i])
	}
	return "", "", false
}
