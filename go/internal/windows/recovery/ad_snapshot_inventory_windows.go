// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"errors"
	"encoding/json"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
	"fmt"
	"strings"
	"syscall"
)

// adShadowSource is an internal transfer record for the future requester
// integration. Values must come from the same verified native VSS session,
// not from an external request, live filesystem or persisted discovery.
type adShadowSource struct {
	VolumeGUID string
	Device string
	SetID string
	SnapshotID string
}

type adShadowReader struct {
	sources map[string]adShadowSource
	checked map[string]bool
	checkDirectory func(string)error
	readDirectory func(string,string,int)([]adPreviewEntry,error)
	readJunction func(string)(adJunctionNames,error)
}

func validADShadowDevicePath(s string)bool{
	const prefix=`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy`
	if !strings.HasPrefix(s,prefix){return false}
	tail:=strings.TrimPrefix(s,prefix)
	if len(tail)==0||len(tail)>10{return false}
	for _,r:=range tail{if r<'0'||r>'9'{return false}}
	return true
}

// newADShadowReader checks mapping identity and shape only. The VSS
// requester independently verifies native properties and writer health.
func newADShadowReader(sources []adShadowSource,check func(string)error,read func(string,string,int)([]adPreviewEntry,error))(*adShadowReader,error){
	if len(sources)==0||len(sources)>64||check==nil||read==nil{return nil,fmt.Errorf("invalid shadow source reader inputs")}
	r:=&adShadowReader{sources:map[string]adShadowSource{},checked:map[string]bool{},checkDirectory:check,readDirectory:read,readJunction:readADJunctionAtPath}
	devices,ids:=map[string]bool{},map[string]bool{}
	set:=sources[0].SetID
	if !nonzeroUUID(set,false){return nil,fmt.Errorf("invalid snapshot set ID")}
	for _,s:=range sources{
		g,err:=guidRoot(s.VolumeGUID)
		if err!=nil||len(s.VolumeGUID)!=49||s.SetID!=set||!nonzeroUUID(s.SnapshotID,false)||s.SnapshotID==set||
			!validADShadowDevicePath(s.Device)||devices[s.Device]||ids[s.SnapshotID]{
			return nil,fmt.Errorf("invalid or conflicting shadow source mapping")
		}
		if _,ok:=r.sources[g];ok{return nil,fmt.Errorf("duplicate source volume mapping")}
		r.sources[g]=s
		devices[s.Device]=true
		ids[s.SnapshotID]=true
	}
	return r,nil
}

// Map only canonical original volume paths to the exact snapshot device.
// Never accept a caller-supplied device path, relative path, drive alias,
// alternate stream or ambiguous Win32-normalized path segment.
func (r *adShadowReader) path(original string)(string,[]string,error){
	g,err:=guidRoot(original)
	if err!=nil||len(original)>32760{return "",nil,fmt.Errorf("invalid original shadow source path")}
	s,ok:=r.sources[g]
	if !ok{return "",nil,fmt.Errorf("source volume has no verified shadow mapping")}
	tail:=original[49:]
	parts:=[]string{}
	if tail!=""{
		parts=strings.Split(tail,"\\")
		for _,p:=range parts{
			if err:=validateADEntryName(p);err!=nil{return "",nil,err}
			if strings.HasSuffix(p,".")||strings.HasSuffix(p," "){return "",nil,fmt.Errorf("ambiguous shadow path segment")}
			for _,c:=range p{if c<32{return "",nil,fmt.Errorf("control character in shadow path")}}
		}
	}
	if len(parts)>adPreviewMaxDepth{return "",nil,fmt.Errorf("shadow path depth exceeds limit")}
	return s.Device+"\\",parts,nil
}

// Check every ancestor, not merely the final directory. The shadow volume
// is immutable for this session. A junction must never redirect a query
// to live storage; the cache is scoped strictly to this reader/session.
func (r *adShadowReader) directory(original,spec string,limit int)([]adPreviewEntry,error){
	if err:=validateADFileSpec(spec);err!=nil{return nil,err}
	root,parts,err:=r.path(original)
	if err!=nil{return nil,err}
	dir,err:=r.checkedDirectoryPath(root,parts)
	if err!=nil{return nil,err}
	return r.readDirectory(dir,spec,limit)
}

func (r *adShadowReader) checkedDirectoryPath(root string,parts []string)(string,error){
	dir:=root
	check:=func(p string)error{
		if r.checked[p]{return nil}
		if len(r.checked)>=adPreviewMaxEntries{return fmt.Errorf("shadow ancestor budget exceeded")}
		if err:=r.checkDirectory(p);err!=nil{return err}
		r.checked[p]=true
		return nil
	}
	if err:=check(dir);err!=nil{return "",err}
	for _,part:=range parts{
		dir=adJoinNative(dir,part)
		if err:=check(dir);err!=nil{return "",err}
	}
	return dir,nil
}

func checkADShadowDirectory(path string)(err error){
	p,err:=syscall.UTF16PtrFromString(path)
	if err!=nil{return err}
	handle,err:=syscall.CreateFile(p,0x80,syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,nil,syscall.OPEN_EXISTING,syscall.FILE_FLAG_BACKUP_SEMANTICS|0x00200000,0)
	if err!=nil{return fmt.Errorf("shadow directory metadata: %w",err)}
	defer func(){err=errors.Join(err,syscall.CloseHandle(handle))}()
	var info syscall.ByHandleFileInformation
	if err:=syscall.GetFileInformationByHandle(handle,&info);err!=nil{return err}
	if info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY==0||info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT!=0{
		return fmt.Errorf("shadow ancestor is not an ordinary directory")
	}
	return nil
}

// ADSnapshotInventory preserves original paths and writer ownership while
// enumerating ONLY the mapped shadow devices. It is not a recovery manifest
// and does not read protected bytes or declare coverage.
type ADSnapshotInventory struct {
	Preview ADFilePreview `json:"preview"`
	State string `json:"state"`
	CoverageState string `json:"coverage_state"`
	CaptureState string `json:"capture_state"`
}

// inventoryADSnapshot uses the same-session candidate and previously
// resolved exclusion observations supplied by the future integration.
// No live expand/resolve call occurs, and no live matches are reused.
// Exclusion and reparse review remain explicit.
func inventoryADSnapshot(boundary ADRecoveryBoundaryObservation,exclusions []ADPreviewExclusion,r *adShadowReader)(ADSnapshotInventory,error){
	var out ADSnapshotInventory
	if r==nil{return out,fmt.Errorf("verified shadow reader required")}
	c:=boundary.Candidate
	roots:=map[string]ADWriterPathObservation{}
	for _,p:=range c.RootObservations{
		if _,ok:=roots[p.DeclaredPath];ok{return out,fmt.Errorf("duplicate declaration root")}
		roots[p.DeclaredPath]=p
	}
	// Fail before enumerating if any selected source root is unresolved
	// or absent from the shadow set.
	for _,d:=range c.DeclaredSets{
		p,ok:=roots[d.Set.Path]
		if !ok||p.State!="root_volume_observed"{return out,fmt.Errorf("unresolved snapshot declaration root")}
		if _,_,err:=r.path(p.ResolvedPath);err!=nil{return out,err}
	}
	if len(c.DeclaredSets)==0{return out,fmt.Errorf("no snapshot source declarations")}
	// Require every exclusion record from the same-session metadata.
	// This preserves duplicates and exact writer/instance ownership.
	expected:=map[adExclusionIdentity]int{}
	for _,w:=range c.SelectedWriters{
		if w.Details==nil{return out,fmt.Errorf("missing selected writer metadata")}
		for _,s:=range w.Details.ExcludeFileSets{
			k,err:=adExclusionKey(w.WriterID,w.InstanceID,"writer_exclude",s)
			if err!=nil{return out,err}
			expected[k]++
		}
	}
	for _,w:=range c.SnapshotExclusionWriters{
		for _,s:=range w.FileSets{
			k,err:=adExclusionKey(w.WriterID,w.InstanceID,"snapshot_exclude",s)
			if err!=nil{return out,err}
			expected[k]++
		}
	}
	for _,x:=range exclusions{
		k,err:=adExclusionKey(x.WriterID,x.InstanceID,x.Kind,x.Set)
		if err!=nil{return out,err}
		if expected[k]<=0||x.Root.DeclaredPath!=x.Set.Path{return out,fmt.Errorf("unexpected snapshot exclusion observation")}
		expected[k]--
	}
	for _,n:=range expected{if n!=0{return out,fmt.Errorf("missing snapshot exclusion observation")}}
	p:=ADFilePreview{Boundary:boundary,Matches:[]ADPreviewMatch{},Directories:[]ADPreviewDirectory{},
		Exclusions:append([]ADPreviewExclusion{},exclusions...),Issues:[]ADPreviewIssue{},
		State:"live_file_preview_observed",CoverageState:"not_established",CaptureState:"not_performed"}
	scanADDeclaredSets(&p,roots,newADPreviewScan(r.directory))
	var err error
	p.Junctions,err=observeADJunctions(p,r.junction)
	if err!=nil{return out,err}
	state:="snapshot_inventory_observed_coverage_unverified"
	if p.State!="live_file_preview_observed"{state="snapshot_inventory_review_required"}
	p.State=state
	out=ADSnapshotInventory{Preview:p,State:state,CoverageState:"not_established",CaptureState:"not_performed"}
	return out,nil
}

type adExclusionIdentity struct{Writer,Instance,Kind,Set string}

func adExclusionKey(writer,instance,kind string,s ad.VSSFileSet)(adExclusionIdentity,error){
	b,err:=json.Marshal(s)
	return adExclusionIdentity{writer,instance,kind,string(b)},err
}

func (r *adShadowReader) junction(original string)(adJunctionNames,error){
	root,parts,err:=r.path(original)
	if err!=nil{return adJunctionNames{},err}
	if len(parts)==0||r.readJunction==nil{return adJunctionNames{},fmt.Errorf("invalid shadow junction source")}
	parent,err:=r.checkedDirectoryPath(root,parts[:len(parts)-1])
	if err!=nil{return adJunctionNames{},err}
	return r.readJunction(adJoinNative(parent,parts[len(parts)-1]))
}
