// =======================================
// @author : parkjunhong77@gmail.com
// @title : 호스트 SBOM 생성기 (CycloneDX 1.5 JSON / SPDX 2.3 JSON)
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

// Package sbom은 AuditReport에 수집된 OS 패키지 및 의존성 인벤토리를
// CycloneDX 1.5 JSON 및 SPDX 2.3 JSON 표준 포맷으로 직렬화합니다.
package sbom

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

// FileVersion은 동일 패키지에 대한 당일 커밋 순번 기반 버전(YYYY.MM.DD.N)입니다.
const FileVersion = "2026.12.23.1"

// Input은 SBOM 생성에 필요한 호스트 및 패키지 인벤토리 메타데이터입니다.
type Input struct {
	ReportID    string
	Hostname    string
	ToolVersion string
	Timestamp   time.Time
	OSInfo      sysenv.OSInfo
	Packages    []sysenv.PackageInfo
}

type cdxBOM struct {
	BOMFormat    string         `json:"bomFormat"`
	SpecVersion  string         `json:"specVersion"`
	SerialNumber string         `json:"serialNumber,omitempty"`
	Version      int            `json:"version"`
	Metadata     cdxMetadata    `json:"metadata"`
	Components   []cdxComponent `json:"components"`
}

type cdxMetadata struct {
	Timestamp string `json:"timestamp"`
	Component struct {
		Type string `json:"type"`
		Name string `json:"name"`
	} `json:"component"`
}

type cdxComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	PURL    string `json:"purl,omitempty"`
}

// WriteCycloneDX는 CycloneDX 1.5 JSON 포맷으로 w에 출력합니다.
func WriteCycloneDX(w io.Writer, in Input) error {
	ts := in.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	var doc cdxBOM
	doc.BOMFormat = "CycloneDX"
	doc.SpecVersion = "1.5"
	doc.Version = 1
	if in.ReportID != "" {
		doc.SerialNumber = "urn:secaudit:" + in.ReportID
	}
	doc.Metadata.Timestamp = ts.Format(time.RFC3339)
	doc.Metadata.Component.Type = "operating-system"
	doc.Metadata.Component.Name = in.Hostname
	if doc.Metadata.Component.Name == "" {
		doc.Metadata.Component.Name = in.OSInfo.OSDesc
	}
	doc.Components = make([]cdxComponent, 0, len(in.Packages))
	for _, p := range in.Packages {
		if !p.Installed || p.Name == "" {
			continue
		}
		doc.Components = append(doc.Components, cdxComponent{
			Type:    "library",
			Name:    p.Name,
			Version: p.Version,
			PURL:    buildPURL(in.OSInfo, p),
		})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

type spdxDoc struct {
	SPDXVersion       string        `json:"spdxVersion"`
	DataLicense       string        `json:"dataLicense"`
	SPDXID            string        `json:"SPDXID"`
	Name              string        `json:"name"`
	DocumentNamespace string        `json:"documentNamespace"`
	CreationInfo      spdxCreation  `json:"creationInfo"`
	Packages          []spdxPackage `json:"packages"`
}

type spdxCreation struct {
	Created  string   `json:"created"`
	Creators []string `json:"creators"`
}

type spdxPackage struct {
	Name             string `json:"name"`
	SPDXID           string `json:"SPDXID"`
	VersionInfo      string `json:"versionInfo,omitempty"`
	DownloadLocation string `json:"downloadLocation"`
	FilesAnalyzed    bool   `json:"filesAnalyzed"`
	ExternalRefs     []struct {
		ReferenceCategory string `json:"referenceCategory"`
		ReferenceType     string `json:"referenceType"`
		ReferenceLocator  string `json:"referenceLocator"`
	} `json:"externalRefs,omitempty"`
}

// WriteSPDX는 SPDX 2.3 JSON 포맷으로 w에 출력합니다.
func WriteSPDX(w io.Writer, in Input) error {
	ts := in.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	name := in.Hostname
	if name == "" {
		name = "host"
	}
	doc := spdxDoc{
		SPDXVersion:       "SPDX-2.3",
		DataLicense:       "CC0-1.0",
		SPDXID:            "SPDXRef-DOCUMENT",
		Name:              "secaudit-" + name,
		DocumentNamespace: "https://github.com/parkjunhong/secaudit/spdx/" + in.ReportID,
		CreationInfo: spdxCreation{
			Created:  ts.Format(time.RFC3339),
			Creators: []string{"Tool: secaudit-" + in.ToolVersion},
		},
		Packages: make([]spdxPackage, 0, len(in.Packages)),
	}
	for i, p := range in.Packages {
		if !p.Installed || p.Name == "" {
			continue
		}
		sp := spdxPackage{
			Name:             p.Name,
			SPDXID:           fmt.Sprintf("SPDXRef-Package-%d", i+1),
			VersionInfo:      p.Version,
			DownloadLocation: "NOASSERTION",
			FilesAnalyzed:    false,
		}
		purl := buildPURL(in.OSInfo, p)
		if purl != "" {
			sp.ExternalRefs = append(sp.ExternalRefs, struct {
				ReferenceCategory string `json:"referenceCategory"`
				ReferenceType     string `json:"referenceType"`
				ReferenceLocator  string `json:"referenceLocator"`
			}{
				ReferenceCategory: "PACKAGE-MANAGER",
				ReferenceType:     "purl",
				ReferenceLocator:  purl,
			})
		}
		doc.Packages = append(doc.Packages, sp)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func buildPURL(osInfo sysenv.OSInfo, p sysenv.PackageInfo) string {
	switch p.Arch {
	case "go", "golang":
		return fmt.Sprintf("pkg:golang/%s@%s", p.Name, p.Version)
	case "npm":
		return fmt.Sprintf("pkg:npm/%s@%s", p.Name, p.Version)
	case "pypi":
		return fmt.Sprintf("pkg:pypi/%s@%s", p.Name, p.Version)
	case "maven":
		return fmt.Sprintf("pkg:maven/%s@%s", p.Name, p.Version)
	case "cargo":
		return fmt.Sprintf("pkg:cargo/%s@%s", p.Name, p.Version)
	}
	distro := strings.ToLower(strings.TrimSpace(osInfo.DistroID))
	switch osInfo.PkgMgr {
	case "dpkg":
		if distro == "" {
			distro = "debian"
		}
		return fmt.Sprintf("pkg:deb/%s/%s@%s", distro, p.Name, p.Version)
	case "rpm":
		if distro == "" {
			distro = "rhel"
		}
		return fmt.Sprintf("pkg:rpm/%s/%s@%s", distro, p.Name, p.Version)
	case "apk":
		return fmt.Sprintf("pkg:apk/alpine/%s@%s", p.Name, p.Version)
	default:
		return fmt.Sprintf("pkg:generic/%s@%s", p.Name, p.Version)
	}
}
