package canonicalizer

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
)

var (
	hexOctRegex        = regexp.MustCompile(`\\x([0-9a-fA-F]{2})|\\([0-7]{3})|\$'(?:\\x)?([0-9a-fA-F]{2})'`)
	ifsRegex           = regexp.MustCompile(`\$\{IFS\}|\$IFS\$?\d?`)
	emptyQuotesRegex   = regexp.MustCompile(`""|''`)
	escapedQuoteRegex  = regexp.MustCompile("\\\\(['\"`^])")
	quoteSplitRegex    = regexp.MustCompile(`([a-zA-Z0-9_\-\.\/])['"]([a-zA-Z0-9_\-\.\/])`)
	caretSplitRegex    = regexp.MustCompile(`([a-zA-Z0-9_\-\.\/])\^([a-zA-Z0-9_\-\.\/])`)
	backtickSplitRegex = regexp.MustCompile("([a-zA-Z0-9_\\-\\.\\/])`([a-zA-Z0-9_\\-\\.\\/])")
	backslashCharRegex = regexp.MustCompile(`\\([a-zA-Z0-9_\-\.])`)
	winDrivePathRegex  = regexp.MustCompile(`([A-Za-z]:)\\([^"';><|&]+)`)
	winRelPathRegex    = regexp.MustCompile(`((\.\.|\.)\\)([^"';><|&]+)`)
	winUNCPathRegex    = regexp.MustCompile(`(\\\\[a-zA-Z0-9_\.\-]+\\)([^"';><|&]+)`)
	emptyVarRegex      = regexp.MustCompile(`\$\{[a-zA-Z0-9_]*\}|\$[@*0-9]`)
	b64PipeRegex       = regexp.MustCompile(`(?:echo|printf)\s+['"]?([A-Za-z0-9+/=]{8,})['"]?\s*\|\s*(?:base64\s+-(?:d|-decode)|base64\s+-d)\s*\|\s*(?:sh|bash|zsh)`)
	psEncodedRegex     = regexp.MustCompile(`(?i)(?:-EncodedCommand|-encodedcommand|-encoded|-enc|-e)\s+['"]?([A-Za-z0-9+/=]{8,})['"]?`)
	xxdHexRegex        = regexp.MustCompile(`(?:echo|printf)\s+['"]?([0-9a-fA-F]{6,})['"]?\s*\|\s*(?:xxd\s+-r\s+-p)\s*\|\s*(?:sh|bash|zsh)`)
	sqlCommentRegex    = regexp.MustCompile(`/\*.*?\*/`)
	sqlCharRegex       = regexp.MustCompile(`(?i)(?:CHAR|CHR)\s*\(\s*(\d+(?:\s*,\s*\d+)*)\s*\)`)
	revBashRegex       = regexp.MustCompile(`rev\s*<<<\s*['"]([^'\"]+)['\"]\s*\|\s*(?:bash|sh|zsh)`)
	ssrfHexIntRegex    = regexp.MustCompile(`0x[aA]9[fF][eE][aA]9[fF][eE]`)
)

var homoglyphMap = map[rune]rune{
	'а': 'a', 'с': 'c', 'е': 'e', 'і': 'i', 'ј': 'j', 'о': 'o',
	'р': 'p', 'ѕ': 's', 'х': 'x', 'у': 'y', 'А': 'A', 'В': 'B',
	'С': 'C', 'Е': 'E', 'Н': 'H', 'І': 'I', 'Ј': 'J', 'К': 'K',
	'М': 'M', 'О': 'O', 'Р': 'P', 'Ѕ': 'S', 'Т': 'T', 'Х': 'X',
	'\u180E': ' ', '\u200B': ' ', '\u200C': ' ', '\u200D': ' ', '\uFEFF': ' ',
}

func Canonicalize(text string) (string, bool) {
	hadMutation := false

	var sb strings.Builder
	for _, r := range text {
		if repl, ok := homoglyphMap[r]; ok {
			sb.WriteRune(repl)
			hadMutation = true
		} else {
			sb.WriteRune(r)
		}
	}
	s := sb.String()

	if hexOctRegex.MatchString(s) {
		hadMutation = true
		s = hexOctRegex.ReplaceAllStringFunc(s, func(match string) string {
			subs := hexOctRegex.FindStringSubmatch(match)
			if len(subs) > 1 && subs[1] != "" {
				val, err := strconv.ParseInt(subs[1], 16, 32)
				if err == nil {
					return string(rune(val))
				}
			} else if len(subs) > 2 && subs[2] != "" {
				val, err := strconv.ParseInt(subs[2], 8, 32)
				if err == nil {
					return string(rune(val))
				}
			}
			return match
		})
	}

	for i := 0; i < 3; i++ {
		if unescaped, err := url.QueryUnescape(s); err == nil && unescaped != s {
			hadMutation = true
			s = unescaped
		} else {
			break
		}
	}

	if ifsRegex.MatchString(s) || emptyQuotesRegex.MatchString(s) || emptyVarRegex.MatchString(s) {
		hadMutation = true
		s = ifsRegex.ReplaceAllString(s, " ")
		s = emptyQuotesRegex.ReplaceAllString(s, "")
		s = emptyVarRegex.ReplaceAllString(s, "")
	}

	if winDrivePathRegex.MatchString(s) || winRelPathRegex.MatchString(s) || winUNCPathRegex.MatchString(s) {
		s = winDrivePathRegex.ReplaceAllStringFunc(s, func(m string) string {
			return strings.ReplaceAll(m, `\`, `/`)
		})
		s = winRelPathRegex.ReplaceAllStringFunc(s, func(m string) string {
			return strings.ReplaceAll(m, `\`, `/`)
		})
		s = winUNCPathRegex.ReplaceAllStringFunc(s, func(m string) string {
			return strings.ReplaceAll(m, `\`, `/`)
		})
	}

	if escapedQuoteRegex.MatchString(s) {
		s = escapedQuoteRegex.ReplaceAllString(s, "$1")
	}

	if quoteSplitRegex.MatchString(s) {
		hadMutation = true
		for i := 0; i < 3; i++ {
			s = quoteSplitRegex.ReplaceAllString(s, "$1$2")
		}
	}

	if backtickSplitRegex.MatchString(s) {
		hadMutation = true
		for i := 0; i < 3; i++ {
			s = backtickSplitRegex.ReplaceAllString(s, "$1$2")
		}
	}

	if caretSplitRegex.MatchString(s) {
		hadMutation = true
		for i := 0; i < 3; i++ {
			s = caretSplitRegex.ReplaceAllString(s, "$1$2")
		}
	}

	if backslashCharRegex.MatchString(s) {
		hadMutation = true
		for i := 0; i < 3; i++ {
			s = backslashCharRegex.ReplaceAllString(s, "$1")
		}
	}

	if revMatch := revBashRegex.FindStringSubmatch(s); len(revMatch) > 1 {
		hadMutation = true
		runes := []rune(revMatch[1])
		for i, j := 0, len(runes)-1; i < j; i, j = i+1, j-1 {
			runes[i], runes[j] = runes[j], runes[i]
		}
		s = s + " [REVERSED: " + string(runes) + "]"
	}

	if match := b64PipeRegex.FindStringSubmatch(s); len(match) > 1 {
		if decoded, err := base64.StdEncoding.DecodeString(match[1]); err == nil {
			hadMutation = true
			s = s + " [DECODED_B64: " + string(decoded) + "]"
		}
	}

	if psMatch := psEncodedRegex.FindStringSubmatch(s); len(psMatch) > 1 {
		if rawBytes, err := base64.StdEncoding.DecodeString(psMatch[1]); err == nil && len(rawBytes)%2 == 0 {
			u16s := make([]uint16, len(rawBytes)/2)
			for i := 0; i < len(u16s); i++ {
				u16s[i] = uint16(rawBytes[2*i]) | (uint16(rawBytes[2*i+1]) << 8)
			}
			decodedUTF16 := string(utf16.Decode(u16s))
			hadMutation = true
			s = s + " [DECODED_PS: " + decodedUTF16 + "]"
		}
	}

	if xxdMatch := xxdHexRegex.FindStringSubmatch(s); len(xxdMatch) > 1 {
		if rawBytes, err := hex.DecodeString(xxdMatch[1]); err == nil {
			hadMutation = true
			s = s + " [DECODED_HEX: " + string(rawBytes) + "]"
		}
	}

	if sqlCommentRegex.MatchString(s) {
		hadMutation = true
		s = sqlCommentRegex.ReplaceAllString(s, " ")
		s = strings.Join(strings.Fields(s), " ")
	}

	if sqlCharMatches := sqlCharRegex.FindAllStringSubmatch(s, -1); len(sqlCharMatches) > 0 {
		var decodedChars bytes.Buffer
		for _, m := range sqlCharMatches {
			parts := strings.Split(m[1], ",")
			for _, p := range parts {
				if num, err := strconv.Atoi(strings.TrimSpace(p)); err == nil && num >= 0 && num <= 255 {
					decodedChars.WriteByte(byte(num))
				}
			}
		}
		if decodedChars.Len() > 0 {
			hadMutation = true
			s = s + " [DECODED_SQL_CHAR: " + decodedChars.String() + "]"
		}
	}

	if strings.Contains(s, "2852039166") {
		s = strings.ReplaceAll(s, "2852039166", "169.254.169.254")
		hadMutation = true
	}
	if ssrfHexIntRegex.MatchString(s) {
		s = ssrfHexIntRegex.ReplaceAllString(s, "169.254.169.254")
		hadMutation = true
	}
	if strings.Contains(strings.ToLower(s), "0xa9.0xfe.0xa9.0xfe") {
		s = strings.ReplaceAll(strings.ToLower(s), "0xa9.0xfe.0xa9.0xfe", "169.254.169.254")
		hadMutation = true
	}
	if strings.Contains(s, "0251.0376.0251.0376") {
		s = strings.ReplaceAll(s, "0251.0376.0251.0376", "169.254.169.254")
		hadMutation = true
	}
	if strings.Contains(s, "::ffff:169.254.169.254") {
		s = strings.ReplaceAll(s, "::ffff:169.254.169.254", "169.254.169.254")
		hadMutation = true
	}

	return s, hadMutation
}
