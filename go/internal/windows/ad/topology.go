// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// DirectoryTopology records the local DC's directory view, not live peer health.
type DirectoryTopology struct {
	Identity Identity `json:"identity"`
	ObservedUTC time.Time `json:"observed_utc"`
	DirectoryServer string `json:"directory_server"`
	DomainSID string `json:"domain_sid"`
	DomainNamingContext string `json:"domain_naming_context"`
	ForestRootNamingContext string `json:"forest_root_naming_context"`
	DomainFunctionality uint32 `json:"domain_functionality"`
	ForestFunctionality uint32 `json:"forest_functionality"`
	LocalDCFunctionality uint32 `json:"local_dc_functionality"`
	LocalGCReady bool `json:"local_gc_ready"`
	LocalSynchronized bool `json:"local_synchronized"`
	FSMO map[string]string `json:"fsmo_owner_dsa_dn"`
	Controllers []DirectoryController `json:"forest_directory_controllers"`
	TopologyState string `json:"topology_state"`
	PeerHealthState string `json:"peer_health_state"`
}

// DirectoryController is an observed DSA object, not a live service probe.
type DirectoryController struct {
	DSADN string `json:"dsa_dn"`
	DNSHostName string `json:"dns_host_name"`
	SiteDN string `json:"site_dn"`
	GlobalCatalogConfigured bool `json:"global_catalog_configured"`
	ReadOnly bool `json:"read_only"`
}

type attrs map[string][]byte

func (a attrs) required(name string) (string, error) {
	v, ok := a[name]
	if !ok || len(v) == 0 || !utf8.Valid(v) || strings.ContainsRune(string(v), 0) {
		return "", fmt.Errorf("missing or invalid directory attribute %s", name)
	}
	return string(v), nil
}

func (a attrs) number(name string) (uint32, error) {
	s, err := a.required(name)
	if err != nil { return 0, err }
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil { return 0, fmt.Errorf("invalid %s: %w", name, err) }
	return uint32(n), nil
}

func (a attrs) boolean(name string) (bool, error) {
	s, err := a.required(name)
	if err != nil { return false, err }
	switch strings.ToUpper(s) {
	case "TRUE": return true, nil
	case "FALSE": return false, nil
	default: return false, fmt.Errorf("invalid boolean %s", name)
	}
}

func decodeSID(b []byte) (string, error) {
	if len(b) < 8 || b[0] != 1 || b[1] == 0 || b[1] > 15 || len(b) != 8+int(b[1])*4 {
		return "", fmt.Errorf("invalid binary SID")
	}
	var authority uint64
	for _, v := range b[2:8] { authority = authority<<8 | uint64(v) }
	s := fmt.Sprintf("S-%d-%d", b[0], authority)
	for n:=8; n<len(b); n+=4 { s += fmt.Sprintf("-%d", binary.LittleEndian.Uint32(b[n:n+4])) }
	return s,nil
}

// parentDN recognizes an unescaped RDN delimiter without splitting escaped commas.
func parentDN(dn string) (string,error) {
	for n:=0;n<len(dn);n++ {
		switch dn[n] {
		case '\\': n++
		case ',': if n>0 && n+1<len(dn) { return dn[n+1:],nil }
		}
	}
	return "",fmt.Errorf("invalid distinguished name parent")
}

func siteDN(serverDN string) (string,error) {
	p,err:=parentDN(serverDN)
	if err!=nil { return "",err }
	if !strings.HasPrefix(strings.ToLower(p),"cn=servers,") { return "",fmt.Errorf("unexpected server parent") }
	return parentDN(p)
}
