// Command cli-resource adds the same product and release metadata as the Wails GUI.
package main

import (
	"encoding/json"
	"log"
	"os"

	"github.com/disfelz/unblock/internal/version"
	"github.com/tc-hib/winres"
	winver "github.com/tc-hib/winres/version"
)

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func main() {
	data, err := os.ReadFile("build/windows/info.json")
	check(err)
	var config struct {
		Fixed struct {
			FileVersion string `json:"file_version"`
		} `json:"fixed"`
	}
	check(json.Unmarshal(data, &config))
	if config.Fixed.FileVersion == "" {
		log.Fatal("missing numeric file version")
	}
	var v winver.Info
	check(v.Set(0x0409, winver.ProductName, "UNBLOCK"))
	v.SetFileVersion(config.Fixed.FileVersion)
	v.SetProductVersion(config.Fixed.FileVersion)
	check(v.Set(0x0409, winver.ProductVersion, version.Current))
	check(v.Set(0x0409, winver.CompanyName, "disfelz"))
	check(v.Set(0x0409, winver.FileDescription, "UNBLOCK CLI"))
	check(v.Set(0x0409, winver.OriginalFilename, "unblock-cli.exe"))
	var rs winres.ResourceSet
	rs.SetVersionInfo(v)
	f, err := os.OpenFile("cmd/unblock-cli/version_windows_amd64.syso", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	check(err)
	check(rs.WriteObject(f, winres.ArchAMD64))
	check(f.Close())
}
