// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package shell

import (
	"fmt"
	"strings"
)

// operators, longest first within each length class.
var operators = []string{
	";;&", "<<<", "<<-", "&>>",
	"&&", "||", ";;", ";&", "|&", ">>", ">&", "<&", "<>", ">|", "<<", "&>",
	"|", "&", ";", "<", ">", "(", ")",
}

const operatorStart = "|&;<>()"

func isDigit(c byte) bool     { return c >= '0' && c <= '9' }
func isNameStart(c byte) bool { return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
func isNameChar(c byte) bool  { return isNameStart(c) || isDigit(c) }

// next returns the next token.
func (p *parser) next() (token, error) {
	if p.peek != nil {
		t := *p.peek
		p.peek = nil
		return t, nil
	}
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		if c == ' ' || c == '\t' {
			p.pos++
			continue
		}
		if c == '\\' && p.pos+1 < len(p.src) && p.src[p.pos+1] == '\n' {
			p.pos += 2
			continue
		}
		if c == '#' {
			for p.pos < len(p.src) && p.src[p.pos] != '\n' {
				p.pos++
			}
			continue
		}
		break
	}
	if p.pos >= len(p.src) {
		return token{kind: tokEOF, pos: p.pos}, nil
	}
	start := p.pos
	c := p.src[p.pos]
	if c == '\n' {
		p.pos++
		if len(p.heredocs) > 0 {
			if err := p.readHeredocs(); err != nil {
				return token{}, err
			}
		}
		return token{kind: tokNewline, pos: start}, nil
	}
	// IO number: digits directly followed by < or >.
	if isDigit(c) {
		j := p.pos
		for j < len(p.src) && isDigit(p.src[j]) {
			j++
		}
		if j < len(p.src) && (p.src[j] == '<' || p.src[j] == '>') && !(j+1 < len(p.src) && p.src[j+1] == '(') {
			fd := p.src[p.pos:j]
			p.pos = j
			op := p.readOp()
			return token{kind: tokOp, op: op, fd: fd, pos: start}, nil
		}
	}
	// Process substitution starts a word.
	if (c == '<' || c == '>') && p.pos+1 < len(p.src) && p.src[p.pos+1] == '(' {
		return p.lexWord()
	}
	if strings.IndexByte(operatorStart, c) >= 0 {
		op := p.readOp()
		return token{kind: tokOp, op: op, pos: start}, nil
	}
	return p.lexWord()
}

func (p *parser) readOp() string {
	for _, op := range operators {
		if strings.HasPrefix(p.src[p.pos:], op) {
			p.pos += len(op)
			return op
		}
	}
	// Unreachable: callers check operatorStart.
	op := p.src[p.pos : p.pos+1]
	p.pos++
	return op
}

// wordBuilder accumulates one word.
type wordBuilder struct {
	value    strings.Builder
	unknown  bool // some part is not known before the shell runs
	split    bool
	unbound  bool
	glob     bool
	brace    bool
	tilde    bool
	firstExp int // index in value where the first expansion starts; -1 if none

	bracketAt int // value index of a pending unquoted [, -1 if none
	braceAt   int // value index of the outermost pending unquoted {, -1 if none
	braceOpen int
	braceSep  bool
	lastUnq   byte // last unquoted literal byte written, 0 after anything else
}

func newWordBuilder() *wordBuilder {
	return &wordBuilder{firstExp: -1, bracketAt: -1, braceAt: -1}
}

func (w *wordBuilder) mark(at int) {
	if w.firstExp < 0 || at < w.firstExp {
		w.firstExp = at
	}
}

// quotedLit writes literal text that came from quoting.
func (w *wordBuilder) quotedLit(s string) {
	w.value.WriteString(s)
	w.lastUnq = 0
}

// expansion writes the source of an expansion. split says whether its
// result undergoes field splitting.
func (w *wordBuilder) expansion(text string, split bool) {
	w.mark(w.value.Len())
	w.value.WriteString(text)
	w.unknown = true
	if split {
		w.split = true
		w.unbound = true
	}
	w.lastUnq = 0
}

func (w *wordBuilder) build(raw string) Word {
	value := w.value.String()
	word := Word{
		Raw:       raw,
		Value:     value,
		Literal:   !w.unknown,
		Split:     w.split,
		Unbounded: w.unbound,
		Glob:      w.glob,
		Brace:     w.brace,
		Tilde:     w.tilde,
		Prefix:    value,
	}
	if w.firstExp >= 0 {
		word.Prefix = value[:w.firstExp]
	}
	return word
}

// lexWord reads one word starting at p.pos.
func (p *parser) lexWord() (token, error) {
	start := p.pos
	w := newWordBuilder()
	atStart := func() bool { return p.pos == start }
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		switch {
		case c == ' ' || c == '\t' || c == '\n':
			return p.wordToken(start, w), nil
		case (c == '<' || c == '>') && p.pos+1 < len(p.src) && p.src[p.pos+1] == '(' && atStart():
			// Process substitution: the word is a file name for a
			// pipe to the commands inside.
			p.pos += 2
			p.script.Plain = false
			if err := p.parseList(stopParen, 1); err != nil {
				return token{}, err
			}
			w.expansion(p.src[start:p.pos], false)
		case strings.IndexByte(operatorStart, c) >= 0:
			if p.pos == start {
				return token{}, fmt.Errorf("internal: empty word at %d", start)
			}
			return p.wordToken(start, w), nil
		case c == '\\':
			if p.pos+1 >= len(p.src) {
				p.pos++
				w.quotedLit(`\`)
				continue
			}
			if p.src[p.pos+1] == '\n' {
				p.pos += 2
				continue
			}
			w.quotedLit(p.src[p.pos+1 : p.pos+2])
			p.pos += 2
		case c == '\'':
			end := strings.IndexByte(p.src[p.pos+1:], '\'')
			if end < 0 {
				return token{}, fmt.Errorf("unterminated single quote")
			}
			w.quotedLit(p.src[p.pos+1 : p.pos+1+end])
			p.pos += end + 2
		case c == '"':
			p.pos++
			if err := p.doubleQuoted(w); err != nil {
				return token{}, err
			}
		case c == '$':
			p.pos++
			if err := p.dollar(w, false); err != nil {
				return token{}, err
			}
		case c == '`':
			p.pos++
			if err := p.backquote(w, false); err != nil {
				return token{}, err
			}
		case c == '*' || c == '?':
			w.mark(w.value.Len())
			w.value.WriteByte(c)
			w.unknown, w.split, w.glob = true, true, true
			w.lastUnq = c
			p.pos++
		case c == '~' && (atStart() || w.lastUnq == '=' || w.lastUnq == ':'):
			if atStart() {
				w.tilde = true
			}
			w.mark(w.value.Len())
			w.value.WriteByte(c)
			w.unknown = true
			w.lastUnq = c
			p.pos++
		default:
			idx := w.value.Len()
			switch c {
			case '[':
				if w.bracketAt < 0 {
					w.bracketAt = idx
				}
			case ']':
				if w.bracketAt >= 0 && idx > w.bracketAt+1 {
					w.mark(w.bracketAt)
					w.unknown, w.split, w.glob = true, true, true
					w.bracketAt = -1
				}
			case '{':
				if w.braceOpen == 0 {
					w.braceAt = idx
					w.braceSep = false
				}
				w.braceOpen++
			case ',':
				if w.braceOpen > 0 {
					w.braceSep = true
				}
			case '.':
				if w.braceOpen > 0 && w.lastUnq == '.' {
					w.braceSep = true
				}
			case '}':
				if w.braceOpen > 0 {
					w.braceOpen--
					if w.braceOpen == 0 && w.braceSep {
						w.mark(w.braceAt)
						w.unknown, w.split, w.brace = true, true, true
					}
				}
			}
			w.value.WriteByte(c)
			w.lastUnq = c
			p.pos++
		}
	}
	return p.wordToken(start, w), nil
}

func (p *parser) wordToken(start int, w *wordBuilder) token {
	return token{kind: tokWord, word: w.build(p.src[start:p.pos]), pos: start}
}

// doubleQuoted reads the inside of "..." after the opening quote.
func (p *parser) doubleQuoted(w *wordBuilder) error {
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		switch c {
		case '"':
			p.pos++
			w.lastUnq = 0
			return nil
		case '\\':
			if p.pos+1 < len(p.src) && strings.IndexByte("$`\"\\\n", p.src[p.pos+1]) >= 0 {
				if p.src[p.pos+1] != '\n' {
					w.quotedLit(p.src[p.pos+1 : p.pos+2])
				}
				p.pos += 2
				continue
			}
			w.quotedLit(`\`)
			p.pos++
		case '$':
			p.pos++
			if err := p.dollar(w, true); err != nil {
				return err
			}
		case '`':
			p.pos++
			if err := p.backquote(w, true); err != nil {
				return err
			}
		default:
			w.quotedLit(p.src[p.pos : p.pos+1])
			p.pos++
		}
	}
	return fmt.Errorf("unterminated double quote")
}

// dollar reads an expansion after "$" (p.pos is just past it).
func (p *parser) dollar(w *wordBuilder, quoted bool) error {
	start := p.pos - 1
	if p.pos >= len(p.src) {
		w.quotedLit("$")
		return nil
	}
	c := p.src[p.pos]
	switch {
	case c == '(':
		if p.pos+1 < len(p.src) && p.src[p.pos+1] == '(' {
			// $(( is arithmetic, unless it does not close as one: then,
			// as bash does, it is $( followed by a subshell.
			mark := p.save()
			p.pos += 2
			if err := p.skipArith(); err == nil {
				w.expansion(p.src[start:p.pos], !quoted)
				return nil
			}
			p.restore(mark)
		}
		p.pos++
		p.script.Plain = false
		if err := p.parseList(stopParen, 1); err != nil {
			return err
		}
		w.expansion(p.src[start:p.pos], !quoted)
		return nil
	case c == '{':
		p.pos++
		bodyStart := p.pos
		if err := p.skipBraceParam(quoted); err != nil {
			return err
		}
		body := p.src[bodyStart : p.pos-1]
		w.expansion(p.src[start:p.pos], !quoted || strings.Contains(body, "@"))
		return nil
	case c == '\'' && !quoted:
		// $'...' (bash ANSI-C quoting): one field, contents decoded by
		// rules doit does not reproduce.
		j := p.pos + 1
		for j < len(p.src) && p.src[j] != '\'' {
			if p.src[j] == '\\' {
				j++
			}
			j++
		}
		if j >= len(p.src) {
			return fmt.Errorf("unterminated $'")
		}
		p.pos = j + 1
		w.expansion(p.src[start:p.pos], false)
		return nil
	case c == '"' && !quoted:
		// $"..." (locale translation): one field, unknown text.
		w.mark(w.value.Len())
		w.unknown = true
		return nil
	case isNameStart(c):
		j := p.pos
		for j < len(p.src) && isNameChar(p.src[j]) {
			j++
		}
		p.pos = j
		w.expansion(p.src[start:p.pos], !quoted)
		return nil
	case isDigit(c) || strings.IndexByte("@*#?-$!", c) >= 0:
		p.pos++
		w.expansion(p.src[start:p.pos], !quoted || c == '@')
		return nil
	}
	w.quotedLit("$")
	return nil
}

// skipBraceParam skips the body of ${...} through its closing brace,
// parsing any substitutions inside it.
func (p *parser) skipBraceParam(quoted bool) error {
	depth := 1
	scratch := newWordBuilder()
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		switch c {
		case '\\':
			p.pos += 2
		case '\'':
			if quoted {
				p.pos++
				continue
			}
			end := strings.IndexByte(p.src[p.pos+1:], '\'')
			if end < 0 {
				return fmt.Errorf("unterminated single quote in ${")
			}
			p.pos += end + 2
		case '"':
			p.pos++
			if err := p.doubleQuoted(scratch); err != nil {
				return err
			}
		case '$':
			p.pos++
			if err := p.dollar(scratch, true); err != nil {
				return err
			}
		case '`':
			p.pos++
			if err := p.backquote(scratch, true); err != nil {
				return err
			}
		case '{':
			depth++
			p.pos++
		case '}':
			depth--
			p.pos++
			if depth == 0 {
				return nil
			}
		default:
			p.pos++
		}
	}
	return fmt.Errorf("unterminated ${")
}

// skipArith skips an arithmetic expression after "((" through "))",
// parsing any substitutions inside it.
func (p *parser) skipArith() error {
	depth := 0
	scratch := newWordBuilder()
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		switch c {
		case '(':
			depth++
			p.pos++
		case ')':
			if depth == 0 {
				if p.pos+1 < len(p.src) && p.src[p.pos+1] == ')' {
					p.pos += 2
					return nil
				}
				return fmt.Errorf("arithmetic expression is not closed with ))")
			}
			depth--
			p.pos++
		case '\\':
			p.pos += 2
		case '\'':
			end := strings.IndexByte(p.src[p.pos+1:], '\'')
			if end < 0 {
				return fmt.Errorf("unterminated single quote in arithmetic")
			}
			p.pos += end + 2
		case '"':
			p.pos++
			if err := p.doubleQuoted(scratch); err != nil {
				return err
			}
		case '$':
			p.pos++
			if err := p.dollar(scratch, true); err != nil {
				return err
			}
		case '`':
			p.pos++
			if err := p.backquote(scratch, true); err != nil {
				return err
			}
		default:
			p.pos++
		}
	}
	return fmt.Errorf("unterminated arithmetic expression")
}

// backquote reads `...` after the opening backquote and parses the
// commands inside it.
func (p *parser) backquote(w *wordBuilder, quoted bool) error {
	start := p.pos - 1
	var inner strings.Builder
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		if c == '`' {
			p.pos++
			p.script.Plain = false
			sub := &parser{src: inner.String(), script: p.script}
			if err := sub.parseList(stopEOF, 1); err != nil {
				return fmt.Errorf("in backquotes: %w", err)
			}
			w.expansion(p.src[start:p.pos], !quoted)
			return nil
		}
		if c == '\\' && p.pos+1 < len(p.src) {
			n := p.src[p.pos+1]
			if n == '$' || n == '`' || n == '\\' || (quoted && n == '"') {
				inner.WriteByte(n)
				p.pos += 2
				continue
			}
		}
		inner.WriteByte(c)
		p.pos++
	}
	return fmt.Errorf("unterminated backquote")
}

// parserMark is a point to return to when one reading of the input
// fails and another is tried.
type parserMark struct {
	pos      int
	commands int
	plain    bool
	heredocs int
}

func (p *parser) save() parserMark {
	return parserMark{pos: p.pos, commands: len(p.script.Commands), plain: p.script.Plain, heredocs: len(p.heredocs)}
}

func (p *parser) restore(m parserMark) {
	p.pos = m.pos
	p.script.Commands = p.script.Commands[:m.commands]
	p.script.Plain = m.plain
	p.heredocs = p.heredocs[:m.heredocs]
	p.hdQuoted = p.hdQuoted[:m.heredocs]
}
