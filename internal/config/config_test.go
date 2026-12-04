package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestConfigStore_BasicAndAtomic(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "rules.json")

	store, err := NewStore(cfgPath)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}

	cfg := store.Config()
	if cfg.Version != CurrentVersion {
		t.Errorf("got version %d, want %d", cfg.Version, CurrentVersion)
	}
	if cfg.EngineOn {
		t.Errorf("fresh config has EngineOn=true, want false")
	}
	if !cfg.Settings.BypassLAN {
		t.Errorf("fresh config must default bypass_lan=true")
	}

	// Mutate to add a rule
	err = store.Mutate(func(c *Config) error {
		c.Rules["curl.exe"] = RuleEntry{Adapter: "Ethernet", DownPolicy: DownPolicyAutomatic}
		return nil
	})
	if err != nil {
		t.Fatalf("Mutate failed: %v", err)
	}

	if _, err := os.Stat(cfgPath); err != nil {
		t.Fatalf("rules.json was not created: %v", err)
	}

	// Mutate again to verify .bak creation
	err = store.Mutate(func(c *Config) error {
		c.Rules["powershell.exe"] = RuleEntry{Adapter: "Wi-Fi", DownPolicy: DownPolicyBlock}
		return nil
	})
	if err != nil {
		t.Fatalf("Mutate 2 failed: %v", err)
	}

	bakPath := cfgPath + ".bak"
	if _, err := os.Stat(bakPath); err != nil {
		t.Fatalf(".bak file was not created: %v", err)
	}

	// Reload from new store instance
	store2, err := NewStore(cfgPath)
	if err != nil {
		t.Fatalf("Reload failed: %v", err)
	}
	cfg2 := store2.Config()
	if len(cfg2.Rules) != 2 {
		t.Errorf("got %d rules, want 2", len(cfg2.Rules))
	}
}

func TestConfigMigrationV2NormalizesRulesAndBypass(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "rules.json")
	raw := `{
	  "version": 2,
	  "settings": {"main_connection": "Ethernet", "main_down_policy": "fallback", "ipv6": "clamp"},
	  "rules": {
	    "C:/Games/App.exe": {"adapter": "Wi-Fi", "down_policy": "bogus"},
	    "legacy.exe": {"adapter": "(block)", "down_policy": "automatic"}
	  }
	}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0644); err != nil {
		t.Fatalf("write v2 config: %v", err)
	}

	store, err := NewStore(cfgPath)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	cfg := store.Config()
	if cfg.Version != CurrentVersion {
		t.Errorf("version = %d, want %d", cfg.Version, CurrentVersion)
	}
	if !cfg.Settings.BypassLAN {
		t.Error("v2 config must migrate bypass_lan to true")
	}
	r, ok := cfg.Rules[`c:\games\app.exe`]
	if !ok {
		t.Fatalf("rule key was not normalized: %#v", cfg.Rules)
	}
	if r.DownPolicy != DownPolicyAutomatic {
		t.Errorf("invalid down policy = %q, want automatic", r.DownPolicy)
	}
	if legacy := cfg.Rules["legacy.exe"]; legacy.Adapter != "Block" {
		t.Errorf("legacy (block) adapter = %q, want Block", legacy.Adapter)
	}
}

func TestValidIPv6(t *testing.T) {
	for _, mode := range []string{"clamp", "relay", "off"} {
		if !ValidIPv6(mode) {
			t.Errorf("ValidIPv6(%q) = false", mode)
		}
	}
	for _, mode := range []string{"", "auto", "OFF", "bogus"} {
		if ValidIPv6(mode) {
			t.Errorf("ValidIPv6(%q) = true", mode)
		}
	}
}

func TestValidateBypassCIDRs(t *testing.T) {
	got, err := ValidateBypassCIDRs([]string{" 10.1.2.3/8 ", "", "192.168.1.0/24"})
	if err != nil {
		t.Fatalf("ValidateBypassCIDRs: %v", err)
	}
	if len(got) != 2 || got[0] != "10.0.0.0/8" || got[1] != "192.168.1.0/24" {
		t.Fatalf("got %#v", got)
	}
	if _, err := ValidateBypassCIDRs([]string{"not-a-cidr"}); err == nil {
		t.Fatal("expected error for invalid CIDR")
	}
}

func TestConfigStore_CorruptionFallback(t *testing.T) {
	tmpDir := t.TempDir()
	cfgPath := filepath.Join(tmpDir, "rules.json")

	store, err := NewStore(cfgPath)
	if err != nil {
		t.Fatalf("NewStore failed: %v", err)
	}

	err = store.Mutate(func(c *Config) error {
		c.Settings.MainConnection = "Ethernet"
		return nil
	})
	if err != nil {
		t.Fatalf("Mutate 1 failed: %v", err)
	}

	// Trigger .bak creation
	err = store.Mutate(func(c *Config) error {
		c.Settings.MainDownPolicy = MainDownPolicyBlock
		return nil
	})
	if err != nil {
		t.Fatalf("Mutate 2 failed: %v", err)
	}

	// Corrupt primary file
	if err := os.WriteFile(cfgPath, []byte("{ corrupt json: [}"), 0644); err != nil {
		t.Fatalf("corrupt write failed: %v", err)
	}

	// Reloading should fall back to .bak
	storeRecovered, err := NewStore(cfgPath)
	if err != nil {
		t.Fatalf("NewStore with corrupt primary failed: %v", err)
	}
	cfg := storeRecovered.Config()
	if cfg.Settings.MainConnection != "Ethernet" {
		t.Errorf("fallback did not restore from .bak, got %s", cfg.Settings.MainConnection)
	}

	// Now corrupt .bak as well
	if err := os.WriteFile(cfgPath+".bak", []byte("also corrupt garbage"), 0644); err != nil {
		t.Fatalf("corrupt bak failed: %v", err)
	}

	// Reloading with both corrupt must not crash, should return default config
	storeDefault, err := NewStore(cfgPath)
	if err != nil {
		t.Fatalf("NewStore with both corrupt failed: %v", err)
	}
	cfgDef := storeDefault.Config()
	if cfgDef.Settings.MainConnection != "auto" {
		t.Errorf("expected default auto, got %s", cfgDef.Settings.MainConnection)
	}
}
