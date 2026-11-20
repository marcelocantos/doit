// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

// Package shell reads a command string the way sh -c will: it finds every
// simple command the shell can run (including those inside subshells,
// compound commands, functions and substitutions) and, for each word,
// either the exact field the shell will produce after quote removal or
// the fact that the field cannot be known before the shell runs
// (parameter and command substitution, arithmetic, globbing, brace and
// tilde expansion).
//
// Policy rules use it instead of splitting the raw string on spaces,
// which compares the text as written with words the shell never sees
// ('/' is the word /, /"usr" is /usr, /[u]sr is a pattern).
//
// The grammar is POSIX sh plus the bash forms that bash accepts when run
// as sh ([[ ]], (( )), $'...', process substitution, arrays,
// brace expansion). Input it cannot read is an error; callers must treat
// such a command as unknown, never as safe.
package shell

import (
	"fmt"
	"strings"
)

// Word is one shell word as it will reach a command.
type Word struct {
	// Raw is the word as written.
	Raw string
	// Value is the word after quote removal. When Literal is true it is
	// exactly the one field the shell passes. Otherwise expansions are
	// left in their written form and Value is only descriptive.
	Value string
	// Literal is true when the shell performs no expansion on the word:
	// it becomes exactly one field, equal to Value.
	Literal bool
	// Split is true when the word can become zero, one or several
	// fields: an unquoted expansion (field splitting), "$@", a glob or a
	// brace expansion. A non-literal word with Split false becomes
	// exactly one field whose content is unknown.
	Split bool
	// Unbounded is true when fields after the first can be any text at
	// all (field splitting of an unquoted expansion, or "$@"). Fields of
	// a glob or brace expansion all start with Prefix.
	Unbounded bool
	// Prefix is the literal text (after quote removal) that every field
	// of a non-literal word starts with: the part before its first
	// expansion. For a literal word it equals Value.
	Prefix string
	// Glob is true when the word contains an unquoted pattern character
	// (*, ?, or a bracket expression).
	Glob bool
	// Brace is true when the word contains an unquoted brace expansion.
	Brace bool
	// Tilde is true when the word starts with an unquoted tilde.
	Tilde bool
}

// Redirect is one redirection of a simple command.
type Redirect struct {
	Op     string // "<", ">", ">>", "<<", "<<-", "<<<", ">&", "<&", "<>", ">|", "&>", "&>>"
	Fd     string // explicit descriptor number, "" when absent
	Target Word   // file, descriptor or here-document delimiter
}

// Command is one simple command.
type Command struct {
	Assigns   []Word // NAME=value words before the command name
	Words     []Word // command name and arguments
	Redirects []Redirect
	// Nested is true when the command runs inside a subshell, compound
	// command, function body, substitution or nested parse.
	Nested bool
}

// Literal reports whether every word and assignment of c is literal.
func (c *Command) Literal() bool {
	for _, w := range c.Words {
		if !w.Literal {
			return false
		}
	}
	for _, w := range c.Assigns {
		if !w.Literal {
			return false
		}
	}
	return true
}

// Args returns the values of c's words. Meaningful as the exact argv
// only when c.Literal().
func (c *Command) Args() []string {
	out := make([]string, len(c.Words))
	for i, w := range c.Words {
		out[i] = w.Value
	}
	return out
}

// Script is a parsed command string.
type Script struct {
	// Commands lists every simple command in source order, nested ones
	// included.
	Commands []*Command
	// Plain is true when the string is only simple commands joined by
	// ;, &, &&, ||, | and newlines: no subshell, group, compound command,
	// function definition, substitution or process substitution.
	Plain bool
	// Aliases is true when the string defines an alias and runs another
	// command after it. sh expands aliases on later lines, so a later
	// command name may stand for any text.
	Aliases bool
}

// Single returns the one simple command when the script is a plain,
// single simple command, or nil.
func (s *Script) Single() *Command {
	if s == nil || !s.Plain || s.Aliases || len(s.Commands) != 1 {
		return nil
	}
	return s.Commands[0]
}

// Parse reads src as sh -c would.
func Parse(src string) (*Script, error) {
	// A NUL ends the C string passed to sh. The bytes after it are not
	// part of the command sh would see, and they are not a reason to
	// trust the bytes before it: refuse the whole string.
	if strings.IndexByte(src, 0) >= 0 {
		return nil, fmt.Errorf("command contains a NUL byte")
	}
	p := &parser{src: src, script: &Script{Plain: true}}
	if err := p.parseList(stopEOF, 0); err != nil {
		return nil, err
	}
	// A here-document still pending at the end of input has an empty
	// body: sh warns and runs the command.
	//
	// sh expands aliases on lines after the one that defines them, so an
	// alias definition followed by any other command means that command's
	// name may stand for other text.
	for i, c := range p.script.Commands {
		if len(c.Words) > 0 && c.Words[0].Literal && c.Words[0].Value == "alias" && i < len(p.script.Commands)-1 {
			p.script.Aliases = true
		}
	}
	return p.script, nil
}

// tokKind classifies a token.
type tokKind int

const (
	tokEOF tokKind = iota
	tokWord
	tokOp
	tokNewline
)

type token struct {
	kind tokKind
	op   string // for tokOp
	word Word   // for tokWord
	fd   string // for redirection operators: the IO number before it
	pos  int
}

// stopKind says what ends a list.
type stopKind int

const (
	stopEOF     stopKind = iota // end of input
	stopParen                   // a ")" (subshell, $( ), process substitution)
	stopBrace                   // a "}" word (group, ${ } is lexed separately)
	stopKeyword                 // one of the closing reserved words in stopWords
	stopCase                    // ";;", ";&", ";;&" or "esac" inside a case item
)

type parser struct {
	src      string
	pos      int
	script   *Script
	heredocs []string // pending here-document delimiters, read after the next newline
	hdQuoted []bool
	// peeked token, if any
	peek *token
}

// reserved words that open or continue compound commands. They are
// recognised only where a command name may start.
var reserved = map[string]bool{
	"if": true, "then": true, "else": true, "elif": true, "fi": true,
	"do": true, "done": true, "while": true, "until": true,
	"{": true, "}": true, "!": true, "time": true, "coproc": true,
	"case": true, "esac": true, "for": true, "select": true, "in": true,
	"function": true, "[[": true, "]]": true,
}

// parseList parses commands until the stop condition. depth > 0 marks
// nested commands.
func (p *parser) parseList(stop stopKind, depth int) error {
	return p.parseListUntil(stop, nil, depth)
}

func (p *parser) parseListUntil(stop stopKind, stopWords map[string]bool, depth int) error {
	var cur *Command
	finish := func() {
		if cur != nil && (len(cur.Words) > 0 || len(cur.Assigns) > 0 || len(cur.Redirects) > 0) {
			p.script.Commands = append(p.script.Commands, cur)
		}
		cur = nil
	}
	start := func() *Command {
		if cur == nil {
			cur = &Command{Nested: depth > 0}
		}
		return cur
	}
	atCommandStart := func() bool {
		return cur == nil || (len(cur.Words) == 0 && len(cur.Assigns) == 0 && len(cur.Redirects) == 0)
	}

	for {
		tok, err := p.next()
		if err != nil {
			return err
		}
		switch tok.kind {
		case tokEOF:
			finish()
			if stop != stopEOF {
				return fmt.Errorf("unexpected end of command: a %s is not closed", describeStop(stop))
			}
			return nil
		case tokNewline:
			finish()
			continue
		case tokOp:
			switch tok.op {
			case ";", "&", "&&", "||", "|", "|&":
				finish()
				continue
			case ";;", ";&", ";;&":
				finish()
				if stop == stopCase {
					p.unread(tok)
					return nil
				}
				return fmt.Errorf("unexpected %q", tok.op)
			case ")":
				finish()
				if stop == stopParen {
					return nil
				}
				if stop == stopCase {
					return fmt.Errorf("unexpected %q", tok.op)
				}
				return fmt.Errorf("unexpected %q", tok.op)
			case "(":
				if !atCommandStart() {
					// NAME ( ) — a function definition.
					if cur != nil && len(cur.Words) == 1 && len(cur.Assigns) == 0 && len(cur.Redirects) == 0 {
						if err := p.expectOp(")"); err != nil {
							return err
						}
						cur = nil
						p.script.Plain = false
						if err := p.parseFunctionBody(depth); err != nil {
							return err
						}
						continue
					}
					return fmt.Errorf("unexpected %q", tok.op)
				}
				p.script.Plain = false
				if p.pos < len(p.src) && p.src[p.pos] == '(' {
					// (( arithmetic )) command, unless it does not close
					// as one: then it is a subshell starting with one.
					mark := p.save()
					p.pos++
					if err := p.skipArith(); err == nil {
						if err := p.readTrailingRedirects(start(), depth); err != nil {
							return err
						}
						continue
					}
					p.restore(mark)
				}
				if err := p.parseList(stopParen, depth+1); err != nil {
					return err
				}
				if err := p.readTrailingRedirects(start(), depth); err != nil {
					return err
				}
				continue
			default:
				if isRedirOp(tok.op) {
					if err := p.readRedirect(start(), tok); err != nil {
						return err
					}
					continue
				}
				return fmt.Errorf("unexpected %q", tok.op)
			}
		case tokWord:
			w := tok.word
			if atCommandStart() && w.Literal && w.Raw == w.Value {
				if stop == stopBrace && w.Value == "}" {
					finish()
					return nil
				}
				if stopWords[w.Value] {
					finish()
					p.unread(tok)
					return nil
				}
				if reserved[w.Value] {
					if err := p.reservedWord(w.Value, depth); err != nil {
						return err
					}
					continue
				}
			}
			if atCommandStart() || (cur != nil && len(cur.Words) == 0) {
				if isAssignment(w) {
					c := start()
					if p.pos < len(p.src) && p.src[p.pos] == '(' && strings.HasSuffix(w.Raw, "=") {
						// NAME=( array ) — bash array assignment.
						p.pos++
						p.script.Plain = false
						arr, err := p.readArray()
						if err != nil {
							return err
						}
						w.Raw += arr
						w.Literal = false
						w.Split = false
					}
					c.Assigns = append(c.Assigns, w)
					continue
				}
			}
			c := start()
			c.Words = append(c.Words, w)
		}
	}
}

func describeStop(s stopKind) string {
	switch s {
	case stopParen:
		return `"(" or "$("`
	case stopBrace:
		return `"{"`
	case stopKeyword:
		return "compound command"
	case stopCase:
		return `"case"`
	}
	return "command"
}

// reservedWord handles a reserved word at a command start.
func (p *parser) reservedWord(w string, depth int) error {
	switch w {
	case "!", "coproc":
		// Prefixes of a pipeline; the command follows.
		if w != "!" {
			p.script.Plain = false
		}
		return nil
	case "time":
		p.script.Plain = false
		t, err := p.next()
		if err != nil {
			return err
		}
		if !(t.kind == tokWord && t.word.Literal && t.word.Value == "-p") {
			p.unread(t)
		}
		return nil
	case "{":
		p.script.Plain = false
		return p.parseListUntil(stopBrace, nil, depth+1)
	case "if", "while", "until":
		p.script.Plain = false
		return p.parseCompound(w, depth)
	case "for", "select":
		p.script.Plain = false
		return p.parseFor(depth)
	case "case":
		p.script.Plain = false
		return p.parseCase(depth)
	case "function":
		p.script.Plain = false
		name, err := p.next()
		if err != nil {
			return err
		}
		if name.kind != tokWord {
			return fmt.Errorf("function needs a name")
		}
		// Optional ().
		t, err := p.next()
		if err != nil {
			return err
		}
		if t.kind == tokOp && t.op == "(" {
			if err := p.expectOp(")"); err != nil {
				return err
			}
		} else {
			p.unread(t)
		}
		return p.parseFunctionBody(depth)
	case "[[":
		p.script.Plain = false
		return p.parseDoubleBracket()
	}
	return fmt.Errorf("unexpected reserved word %q", w)
}

// parseCompound parses if/while/until through its closing word. The
// condition and body lists are parsed as ordinary nested lists; the
// separating reserved words are consumed as they appear.
func (p *parser) parseCompound(open string, depth int) error {
	var closer string
	var middles map[string]bool
	switch open {
	case "if":
		closer = "fi"
		middles = map[string]bool{"then": true, "elif": true, "else": true, "fi": true}
	default:
		closer = "done"
		middles = map[string]bool{"do": true, "done": true}
	}
	for {
		if err := p.parseListUntil(stopKeyword, middles, depth+1); err != nil {
			return err
		}
		t, err := p.next()
		if err != nil {
			return err
		}
		if t.kind != tokWord {
			return fmt.Errorf("%s: expected %s", open, closer)
		}
		if t.word.Value == closer {
			return p.readTrailingRedirects(nil, depth)
		}
	}
}

// parseFor parses for/select NAME [in words...] ; do list done.
func (p *parser) parseFor(depth int) error {
	name, err := p.next()
	if err != nil {
		return err
	}
	if name.kind == tokOp && name.op == "(" {
		// for (( ; ; )) — bash arithmetic for.
		if p.pos < len(p.src) && p.src[p.pos] == '(' {
			p.pos++
			if err := p.skipArith(); err != nil {
				return err
			}
		} else {
			return fmt.Errorf("for: unexpected (")
		}
	} else if name.kind != tokWord {
		return fmt.Errorf("for: expected a name")
	}
	// Optional "in words" up to ; or newline, then "do".
	for {
		t, err := p.next()
		if err != nil {
			return err
		}
		switch {
		case t.kind == tokNewline || (t.kind == tokOp && t.op == ";"):
			continue
		case t.kind == tokWord && t.word.Value == "in" && t.word.Literal:
			// The list words are expanded (substitutions inside them run,
			// and were parsed while lexing), not executed as a command.
			for {
				w, err := p.next()
				if err != nil {
					return err
				}
				if w.kind == tokWord {
					continue
				}
				if w.kind == tokNewline || (w.kind == tokOp && w.op == ";") {
					break
				}
				return fmt.Errorf("for: unexpected token in word list")
			}
		case t.kind == tokWord && t.word.Value == "do" && t.word.Literal:
			if err := p.parseListUntil(stopKeyword, map[string]bool{"done": true}, depth+1); err != nil {
				return err
			}
			if _, err := p.next(); err != nil { // done
				return err
			}
			return p.readTrailingRedirects(nil, depth)
		case t.kind == tokWord && t.word.Value == "{" && t.word.Literal:
			if err := p.parseListUntil(stopBrace, nil, depth+1); err != nil {
				return err
			}
			return p.readTrailingRedirects(nil, depth)
		default:
			return fmt.Errorf("for: expected do")
		}
	}
}

// parseCase parses case WORD in (pattern) list ;; ... esac.
func (p *parser) parseCase(depth int) error {
	subject, err := p.next()
	if err != nil {
		return err
	}
	if subject.kind != tokWord {
		return fmt.Errorf("case: expected a word")
	}
	if err := p.skipNewlines(); err != nil {
		return err
	}
	in, err := p.next()
	if err != nil {
		return err
	}
	if in.kind != tokWord || in.word.Value != "in" {
		return fmt.Errorf("case: expected in")
	}
	for {
		if err := p.skipNewlines(); err != nil {
			return err
		}
		t, err := p.next()
		if err != nil {
			return err
		}
		if t.kind == tokWord && t.word.Literal && t.word.Value == "esac" {
			return p.readTrailingRedirects(nil, depth)
		}
		if t.kind == tokOp && t.op == "(" {
			t, err = p.next()
			if err != nil {
				return err
			}
		}
		// Patterns: word ( | word )* )
		for {
			if t.kind != tokWord {
				return fmt.Errorf("case: expected a pattern")
			}
			sep, err := p.next()
			if err != nil {
				return err
			}
			if sep.kind == tokOp && sep.op == ")" {
				break
			}
			if sep.kind == tokOp && sep.op == "|" {
				t, err = p.next()
				if err != nil {
					return err
				}
				continue
			}
			return fmt.Errorf("case: expected ) after pattern")
		}
		if err := p.parseListUntil(stopCase, map[string]bool{"esac": true}, depth+1); err != nil {
			return err
		}
		t, err = p.next()
		if err != nil {
			return err
		}
		if t.kind == tokOp && (t.op == ";;" || t.op == ";&" || t.op == ";;&") {
			continue
		}
		if t.kind == tokWord && t.word.Value == "esac" {
			return p.readTrailingRedirects(nil, depth)
		}
		return fmt.Errorf("case: expected ;; or esac")
	}
}

// parseFunctionBody parses the compound command after a function name.
func (p *parser) parseFunctionBody(depth int) error {
	if err := p.skipNewlines(); err != nil {
		return err
	}
	t, err := p.next()
	if err != nil {
		return err
	}
	switch {
	case t.kind == tokWord && t.word.Literal && t.word.Raw == "{":
		if err := p.parseListUntil(stopBrace, nil, depth+1); err != nil {
			return err
		}
	case t.kind == tokOp && t.op == "(":
		if err := p.parseList(stopParen, depth+1); err != nil {
			return err
		}
	case t.kind == tokWord && t.word.Literal && (t.word.Raw == "if" || t.word.Raw == "while" || t.word.Raw == "until"):
		if err := p.parseCompound(t.word.Raw, depth); err != nil {
			return err
		}
	case t.kind == tokWord && t.word.Literal && (t.word.Raw == "for" || t.word.Raw == "select"):
		if err := p.parseFor(depth); err != nil {
			return err
		}
	case t.kind == tokWord && t.word.Literal && t.word.Raw == "case":
		if err := p.parseCase(depth); err != nil {
			return err
		}
	default:
		return fmt.Errorf("function body must be a compound command")
	}
	return p.readTrailingRedirects(nil, depth)
}

// parseDoubleBracket skips a [[ ... ]] conditional. Its words are
// expanded (substitutions inside them were parsed while lexing) but it
// runs no command. Inside it, < > ( ) && || are part of the expression.
func (p *parser) parseDoubleBracket() error {
	for {
		t, err := p.next()
		if err != nil {
			return err
		}
		switch t.kind {
		case tokEOF:
			return fmt.Errorf("[[ is not closed")
		case tokWord:
			if t.word.Literal && t.word.Raw == "]]" {
				return nil
			}
		case tokNewline:
			// Allowed after && and ||.
		case tokOp:
			switch t.op {
			case "&&", "||", "(", ")", "<", ">", "!":
			default:
				return fmt.Errorf("unexpected %q inside [[ ]]", t.op)
			}
		}
	}
}

// readTrailingRedirects reads redirections that follow a compound
// command. They are attached to c when it is not nil, otherwise to a
// synthetic command with no words so that rules still see them.
func (p *parser) readTrailingRedirects(c *Command, depth int) error {
	for {
		t, err := p.next()
		if err != nil {
			return err
		}
		if t.kind != tokOp || !isRedirOp(t.op) {
			p.unread(t)
			return nil
		}
		if c == nil {
			c = &Command{Nested: depth > 0}
			p.script.Commands = append(p.script.Commands, c)
		}
		if err := p.readRedirect(c, t); err != nil {
			return err
		}
	}
}

func (p *parser) skipNewlines() error {
	for {
		t, err := p.next()
		if err != nil {
			return err
		}
		if t.kind != tokNewline {
			p.unread(t)
			return nil
		}
	}
}

func (p *parser) expectOp(op string) error {
	t, err := p.next()
	if err != nil {
		return err
	}
	if t.kind != tokOp || t.op != op {
		return fmt.Errorf("expected %q", op)
	}
	return nil
}

func (p *parser) unread(t token) {
	tt := t
	p.peek = &tt
}

func isRedirOp(op string) bool {
	switch op {
	case "<", ">", ">>", "<<", "<<-", "<<<", ">&", "<&", "<>", ">|", "&>", "&>>":
		return true
	}
	return false
}

func (p *parser) readRedirect(c *Command, op token) error {
	t, err := p.next()
	if err != nil {
		return err
	}
	if t.kind != tokWord {
		return fmt.Errorf("redirection %q has no target", op.op)
	}
	c.Redirects = append(c.Redirects, Redirect{Op: op.op, Fd: op.fd, Target: t.word})
	if op.op == "<<" || op.op == "<<-" {
		// The delimiter is quote-removed; any quoting makes the body
		// literal.
		quoted := t.word.Raw != t.word.Value || strings.ContainsAny(t.word.Raw, `'"\`)
		delim := t.word.Value
		if op.op == "<<-" {
			delim = "\t" + delim // marker: strip leading tabs
		}
		p.heredocs = append(p.heredocs, delim)
		p.hdQuoted = append(p.hdQuoted, quoted)
	}
	return nil
}

// readHeredocs reads the bodies of pending here-documents, starting at
// p.pos (just after a newline). Unquoted bodies undergo parameter,
// command and arithmetic substitution; the substitutions are parsed so
// that the commands inside them are seen.
func (p *parser) readHeredocs() error {
	docs, quoted := p.heredocs, p.hdQuoted
	p.heredocs, p.hdQuoted = nil, nil
	for i, d := range docs {
		stripTabs := strings.HasPrefix(d, "\t")
		delim := strings.TrimPrefix(d, "\t")
		for {
			if p.pos >= len(p.src) {
				// sh accepts a missing delimiter at end of input (with a
				// warning); the body runs to the end.
				return nil
			}
			end := strings.IndexByte(p.src[p.pos:], '\n')
			var line string
			lineEnd := len(p.src)
			if end >= 0 {
				lineEnd = p.pos + end
			}
			line = p.src[p.pos:lineEnd]
			cmp := line
			if stripTabs {
				cmp = strings.TrimLeft(cmp, "\t")
			}
			if cmp == delim {
				p.pos = lineEnd
				if p.pos < len(p.src) {
					p.pos++
				}
				break
			}
			if !quoted[i] {
				if err := p.scanSubstitutions(line); err != nil {
					return err
				}
			}
			p.pos = lineEnd
			if p.pos < len(p.src) {
				p.pos++
			}
		}
	}
	return nil
}

// scanSubstitutions parses the command and arithmetic substitutions in
// text that undergoes the double-quote expansions (an unquoted
// here-document line).
func (p *parser) scanSubstitutions(text string) error {
	sub := &parser{src: text, script: p.script}
	var w wordBuilder
	for sub.pos < len(sub.src) {
		c := sub.src[sub.pos]
		switch c {
		case '\\':
			sub.pos += 2
		case '$':
			sub.pos++
			if err := sub.dollar(&w, true); err != nil {
				return err
			}
		case '`':
			sub.pos++
			if err := sub.backquote(&w, true); err != nil {
				return err
			}
		default:
			sub.pos++
		}
	}
	return nil
}

// isAssignment reports whether w is NAME=... with an unquoted, literal
// NAME.
func isAssignment(w Word) bool {
	eq := strings.IndexByte(w.Raw, '=')
	if eq <= 0 {
		return false
	}
	name := w.Raw[:eq]
	if strings.HasSuffix(name, "+") {
		name = name[:len(name)-1] // bash NAME+=value
	}
	if name == "" {
		return false
	}
	for i, c := range name {
		if !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 0 && c >= '0' && c <= '9') {
			// NAME[index]= is a bash array element assignment.
			if c == '[' && strings.HasSuffix(name, "]") {
				return true
			}
			return false
		}
	}
	return true
}

// readArray reads a bash array body after "NAME=(" through the closing
// parenthesis and returns its source text.
func (p *parser) readArray() (string, error) {
	start := p.pos - 1
	for {
		t, err := p.next()
		if err != nil {
			return "", err
		}
		switch {
		case t.kind == tokWord, t.kind == tokNewline:
		case t.kind == tokOp && t.op == ")":
			return p.src[start:p.pos], nil
		default:
			return "", fmt.Errorf("unexpected token in array assignment")
		}
	}
}
