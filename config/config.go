package config

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

const (
	CurrentVersion = 1
	FileName       = "sbrt.hcl"
)

type Entry struct {
	Value  string
	Origin string
}

type Config struct {
	Read        []Entry
	Write       []Entry
	Deny        []Entry
	Env         []Entry
	Allow       []Entry
	DenyNet     []Entry
	Passthrough []Entry
	File        string
}

func (c *Config) Add(o *Config) {
	c.Read = append(c.Read, o.Read...)
	c.Write = append(c.Write, o.Write...)
	c.Deny = append(c.Deny, o.Deny...)
	c.Env = append(c.Env, o.Env...)
	c.Allow = append(c.Allow, o.Allow...)
	c.DenyNet = append(c.DenyNet, o.DenyNet...)
	c.Passthrough = append(c.Passthrough, o.Passthrough...)
}

func Dir(home string) string {
	return filepath.Join(home, ".sbrt")
}

func GlobalPath(home string) string {
	return filepath.Join(Dir(home), FileName)
}

func LoadFile(path string) (*Config, error) {
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	return Parse(src, abs)
}

var versionSchema = &hcl.BodySchema{
	Attributes: []hcl.AttributeSchema{{Name: "version"}},
}

var v1Schema = &hcl.BodySchema{
	Attributes: []hcl.AttributeSchema{
		{Name: "version"},
		{Name: "read"},
		{Name: "write"},
		{Name: "deny"},
		{Name: "env"},
	},
	Blocks: []hcl.BlockHeaderSchema{{Type: "network"}},
}

var networkSchema = &hcl.BodySchema{
	Attributes: []hcl.AttributeSchema{
		{Name: "allow"},
		{Name: "deny"},
		{Name: "passthrough"},
	},
}

func Parse(src []byte, filename string) (*Config, error) {
	f, diags := hclsyntax.ParseConfig(src, filename, hcl.InitialPos)
	if diags.HasErrors() {
		return nil, diags
	}

	vc, _, diags := f.Body.PartialContent(versionSchema)
	if diags.HasErrors() {
		return nil, diags
	}
	if attr, ok := vc.Attributes["version"]; ok {
		if err := checkVersion(attr, filename); err != nil {
			return nil, err
		}
	}

	content, diags := f.Body.Content(v1Schema)
	if diags.HasErrors() {
		return nil, diags
	}

	cfg := &Config{File: filename}
	lists := []struct {
		name string
		dst  *[]Entry
	}{
		{"read", &cfg.Read},
		{"write", &cfg.Write},
		{"deny", &cfg.Deny},
		{"env", &cfg.Env},
	}
	for _, l := range lists {
		if attr, ok := content.Attributes[l.name]; ok {
			entries, err := stringList(attr)
			if err != nil {
				return nil, err
			}
			*l.dst = entries
		}
	}

	var seen *hcl.Block
	var err error
	for _, b := range content.Blocks {
		if seen != nil {
			return nil, fmt.Errorf("%s: duplicate network block; first defined at %s",
				b.DefRange, seen.DefRange)
		}
		seen = b
		nc, diags := b.Body.Content(networkSchema)
		if diags.HasErrors() {
			return nil, diags
		}
		if attr, ok := nc.Attributes["allow"]; ok {
			if cfg.Allow, err = stringList(attr); err != nil {
				return nil, err
			}
		}
		if attr, ok := nc.Attributes["deny"]; ok {
			if cfg.DenyNet, err = stringList(attr); err != nil {
				return nil, err
			}
		}
		if attr, ok := nc.Attributes["passthrough"]; ok {
			if cfg.Passthrough, err = stringList(attr); err != nil {
				return nil, err
			}
		}
	}
	return cfg, nil
}

func checkVersion(attr *hcl.Attribute, filename string) error {
	v, diags := attr.Expr.Value(nil)
	if diags.HasErrors() {
		return diags
	}
	if v.IsNull() || !v.IsKnown() || v.Type() != cty.Number {
		return fmt.Errorf("%s: version must be a whole number", attr.Range)
	}
	bf := v.AsBigFloat()
	if !bf.IsInt() {
		return fmt.Errorf("%s: version must be a whole number", attr.Range)
	}
	if bf.Sign() < 1 {
		return fmt.Errorf("%s: version must be 1 or greater", attr.Range)
	}
	if n, acc := bf.Int64(); acc != 0 || n > CurrentVersion {
		return fmt.Errorf("%s: version %s needs a newer sbrt", filename, bf.Text('f', 0))
	}
	return nil
}

func stringList(attr *hcl.Attribute) ([]Entry, error) {
	exprs, diags := hcl.ExprList(attr.Expr)
	if diags.HasErrors() {
		return nil, fmt.Errorf("%s: %s must be a list of strings", attr.Range, attr.Name)
	}
	entries := make([]Entry, 0, len(exprs))
	for _, e := range exprs {
		v, diags := e.Value(nil)
		if diags.HasErrors() {
			return nil, diags
		}
		r := e.Range()
		if v.IsNull() || !v.IsKnown() || v.Type() != cty.String {
			return nil, fmt.Errorf("%s: %s entries must be strings", &r, attr.Name)
		}
		entries = append(entries, Entry{
			Value:  v.AsString(),
			Origin: fmt.Sprintf("%s:%d", r.Filename, r.Start.Line),
		})
	}
	return entries, nil
}
