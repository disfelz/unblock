package manifests

import _ "embed"

//go:embed engines.json
var Engines []byte

//go:embed list-general.txt
var DefaultDomains string
