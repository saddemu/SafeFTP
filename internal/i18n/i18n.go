// Package i18n provides the English and Italian message catalogs, Accept-Language
// negotiation, plural selection and localized dates used by the UI.
package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"golang.org/x/text/language"
)

// Lang is a supported UI language.
type Lang string

// Supported languages.
const (
	En Lang = "en"
	It Lang = "it"
)

// maxAcceptLanguage bounds how much of the Accept-Language header is parsed.
const maxAcceptLanguage = 256

//go:embed *.json
var files embed.FS

// Catalog holds the messages of one language.
type Catalog struct {
	lang Lang
	msgs map[string]string
}

var (
	catalogs = map[Lang]*Catalog{}
	matcher  = language.NewMatcher([]language.Tag{language.English, language.Italian})
)

func init() {
	for _, l := range []Lang{En, It} {
		b, err := files.ReadFile(string(l) + ".json")
		if err != nil {
			panic(fmt.Sprintf("i18n: read %s catalog: %v", l, err))
		}
		m := map[string]string{}
		if err := json.Unmarshal(b, &m); err != nil {
			panic(fmt.Sprintf("i18n: parse %s catalog: %v", l, err))
		}
		catalogs[l] = &Catalog{lang: l, msgs: m}
	}
}

// Negotiate returns the UI language. A configured value of "en" or "it" wins;
// "auto" matches the (truncated) Accept-Language header, defaulting to English.
func Negotiate(configured, acceptLanguage string) Lang {
	switch Lang(configured) {
	case En:
		return En
	case It:
		return It
	}
	if len(acceptLanguage) > maxAcceptLanguage {
		acceptLanguage = acceptLanguage[:maxAcceptLanguage]
	}
	tags, _, err := language.ParseAcceptLanguage(acceptLanguage)
	if err != nil || len(tags) == 0 {
		return En
	}
	_, idx, conf := matcher.Match(tags...)
	if conf == language.No || idx != 1 {
		return En
	}
	return It
}

// For returns the catalog for l; unknown languages yield English.
func For(l Lang) *Catalog {
	if c, ok := catalogs[l]; ok {
		return c
	}
	return catalogs[En]
}

// Lang reports the catalog language.
func (c *Catalog) Lang() Lang { return c.lang }

// T returns the message for key with {0}, {1}... replaced by args. A missing
// key yields "!key!".
func (c *Catalog) T(key string, args ...int) string {
	s, ok := c.msgs[key]
	if !ok {
		return "!" + key + "!"
	}
	for i, a := range args {
		s = strings.ReplaceAll(s, "{"+strconv.Itoa(i)+"}", strconv.Itoa(a))
	}
	return s
}

// N returns the plural form of key (key.one when n == 1, else key.other) with
// {0} replaced by n.
func (c *Catalog) N(key string, n int) string {
	if n == 1 {
		return c.T(key+".one", n)
	}
	return c.T(key+".other", n)
}

// Date formats t in loc as "<day> <month> <year> <HH:MM>"; a zero t yields
// "" and a nil loc means UTC.
func (c *Catalog) Date(t time.Time, loc *time.Location) string {
	if t.IsZero() {
		return ""
	}
	if loc == nil {
		loc = time.UTC
	}
	t = t.In(loc)
	return fmt.Sprintf("%d %s %d %02d:%02d", t.Day(), c.T("month."+strconv.Itoa(int(t.Month()))), t.Year(), t.Hour(), t.Minute())
}
