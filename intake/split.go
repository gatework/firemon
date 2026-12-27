package intake

import "strings"

func listSeparator(r rune) bool {
	switch r {
	case ',', ';', '，', '；', '、', '|', '\r', '\n':
		return true
	}
	return false
}

// halfWidth folds full-width ASCII forms and the Chinese full stop, colon,
// slash and dashes operators paste from documents into ASCII.
func halfWidth(text string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 0xFF01 && r <= 0xFF5E:
			return r - 0xFEE0
		case r == '\u3000':
			return ' '
		case r == '。':
			return '.'
		case r == '—', r == '–', r == '～':
			return '-'
		default:
			return r
		}
	}, text)
}
