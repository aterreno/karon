package model

import "testing"

func TestCycloneDXComponentHelpers(t *testing.T) {
	c := CycloneDXComponent{
		Name: "express",
		Properties: []CycloneDXProperty{
			{Name: "karon:ecosystem", Value: "npm"},
			{Name: "karon:source_dir", Value: "/srv/api"},
		},
		Licenses: MakeLicenseChoices("MIT"),
	}
	if got := c.GetProperty("karon:ecosystem"); got != "npm" {
		t.Fatalf("GetProperty(ecosystem) = %q, want npm", got)
	}
	if got := c.GetProperty("missing"); got != "" {
		t.Fatalf("GetProperty(missing) = %q, want empty", got)
	}
	if got := c.PrimaryLicense(); got != "MIT" {
		t.Fatalf("PrimaryLicense() = %q, want MIT", got)
	}

	// Name-only license fallback & empty license handling
	c2 := CycloneDXComponent{
		Licenses: []CycloneDXLicenseChoice{{License: &CycloneDXLicense{Name: "Custom Commercial"}}},
	}
	if got := c2.PrimaryLicense(); got != "Custom Commercial" {
		t.Fatalf("PrimaryLicense(name fallback) = %q", got)
	}
	if got := MakeLicenseChoices(""); got != nil {
		t.Fatalf("MakeLicenseChoices('') = %v, want nil", got)
	}
	if got := (CycloneDXComponent{}).PrimaryLicense(); got != "" {
		t.Fatalf("empty PrimaryLicense() = %q, want empty", got)
	}
}
