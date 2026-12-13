// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf16"
)

const (
	adMountPointTag = 0xa0000003
	adGetReparsePoint = 0x000900a8
	adMaxReparseData = 16384
	adMaxReparseObservations = 4096
	adDFSRWriterClass = "2707761b-2324-473d-88eb-eb007a359533"
)

// ADJunctionObservation preserves the reparse relationship without opening
// its target. A recognized layout remains a candidate for restore review,
// not permission to omit metadata or reconstruct the link.
type ADJunctionObservation struct {
	Path string `json:"path"`
	Tag uint32 `json:"tag"`
	SubstituteName string `json:"substitute_name,omitempty"`
	PrintName string `json:"print_name,omitempty"`
	TargetPath string `json:"target_path,omitempty"`
	Role string `json:"role"`
	State string `json:"state"`
	Diagnostic string `json:"diagnostic,omitempty"`
}

type adJunctionNames struct { substitute, print string }

// decodeADJunction parses the mount-point REPARSE_DATA_BUFFER. Offsets are
// relative to PathBuffer, lengths are bytes, and padding need not be zero.
// Never infer the destination from the display-only PrintName.
// https://learn.microsoft.com/windows-hardware/drivers/ifs/reparse-points
func decodeADJunction(b []byte) (adJunctionNames,error) {
	var out adJunctionNames
	if len(b)<16 || len(b)>adMaxReparseData || binary.LittleEndian.Uint32(b[:4])!=adMountPointTag ||
		int(binary.LittleEndian.Uint16(b[4:6]))!=len(b)-8 {
		return out,fmt.Errorf("invalid mount-point reparse buffer")
	}
	p:=b[16:]
	read:=func(offset,length uint16,required bool)(string,error){
		o,n:=int(offset),int(length)
		if o%2!=0 || n%2!=0 || o>len(p) || n>len(p)-o || (required && n==0){
			return "",fmt.Errorf("invalid junction name range")
		}
		units:=make([]uint16,n/2)
		for i:=range units {
			units[i]=binary.LittleEndian.Uint16(p[o+2*i:])
			if units[i]==0{return "",fmt.Errorf("embedded NUL in junction name")}
		}
		for i:=0;i<len(units);i++{
			u:=units[i]
			if u>=0xd800 && u<=0xdbff{
				if i+1>=len(units)||units[i+1]<0xdc00||units[i+1]>0xdfff{return "",fmt.Errorf("invalid junction UTF-16")}
				i++
			}else if u>=0xdc00&&u<=0xdfff{return "",fmt.Errorf("invalid junction UTF-16")}
		}
		return string(utf16.Decode(units)),nil
	}
	var err error
	out.substitute,err=read(binary.LittleEndian.Uint16(b[8:10]),binary.LittleEndian.Uint16(b[10:12]),true)
	if err!=nil{return out,err}
	out.print,err=read(binary.LittleEndian.Uint16(b[12:14]),binary.LittleEndian.Uint16(b[14:16]),false)
	return out,err
}

// Read only the reparse object, not its target or any file content.
// https://learn.microsoft.com/windows/win32/api/winioctl/ni-winioctl-fsctl_get_reparse_point
func readADJunction(path string)(out adJunctionNames,err error){
	if _,err:=guidRoot(path);err!=nil{return out,err}
	return readADJunctionAtPath(path)
}

// Internal leaf reader, also used by the verified shadow path adapter.
func readADJunctionAtPath(path string)(out adJunctionNames,err error){
	p,err:=syscall.UTF16PtrFromString(path)
	if err!=nil{return out,err}
	handle,err:=syscall.CreateFile(p,0,syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,nil,syscall.OPEN_EXISTING,syscall.FILE_FLAG_BACKUP_SEMANTICS|0x00200000,0)
	if err!=nil{return out,err}
	defer func(){err=errors.Join(err,syscall.CloseHandle(handle))}()
	var info syscall.ByHandleFileInformation
	if err:=syscall.GetFileInformationByHandle(handle,&info);err!=nil{return out,err}
	if info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT==0 || info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY==0 {
		return out,fmt.Errorf("object is not a directory reparse point")
	}
	b:=make([]byte,adMaxReparseData)
	var n uint32
	if err:=syscall.DeviceIoControl(handle,adGetReparsePoint,nil,0,&b[0],uint32(len(b)),&n,nil);err!=nil{return out,err}
	if n>uint32(len(b)){return out,fmt.Errorf("oversized reparse response")}
	return decodeADJunction(b[:n])
}

// Only ordinary local DOS destinations are classified in this initial
// profile. Reject device namespaces, UNC, alternate streams and dot segments.
// The native substitute name is authoritative; the print name is not.
func localADJunctionTarget(substitute string)(string,error){
	const prefix=`\??\`
	if !strings.HasPrefix(substitute,prefix){return "",fmt.Errorf("unsupported substitute namespace")}
	s:=strings.TrimPrefix(substitute,prefix)
	if len(s)<4 || s[1]!=':' || s[2]!='\\' || !((s[0]>='A'&&s[0]<='Z')||(s[0]>='a'&&s[0]<='z')){
		return "",fmt.Errorf("not an ordinary local DOS target")
	}
	for _,part:=range strings.Split(s[3:],"\\"){
		if err:=validateADEntryName(part);err!=nil{return "",err}
		if strings.HasSuffix(part,".")||strings.HasSuffix(part," "){return "",fmt.Errorf("ambiguous target path segment")}
	}
	return s,nil
}

// Classify by the observed DFSR declaration and configured subscription,
// not the Windows directory, drive letter, domain literal, or print name.
// This is a lexical relationship only. We do not open arbitrary targets.
func classifyADJunction(c ADRecoveryScopeCandidate,path,target string)(string,string){
	unknown:="unclassified_junction"
	state:="junction_target_review_required"
	domain:=c.Host.DomainDNS
	if validateADEntryName(domain)!=nil{return unknown,state}
	var sub ADWriterPathObservation
	for _,p:=range c.ConfiguredPaths{
		if p.Role=="dfsr_sysvol_root"{sub=p.Path}
	}
	if sub.State!="root_volume_observed"{return unknown,state}
	for _,d:=range c.DeclaredSets{
		if !strings.EqualFold(d.WriterID,adDFSRWriterClass)||!d.Set.Recursive{continue}
		for _,root:=range c.RootObservations{
			if root.DeclaredPath!=d.Set.Path||root.State!="root_volume_observed"||!rootRelated(root.ResolvedPath,path,true){continue}
			if root.ExpandedPath=="" || !filepath.IsAbs(root.ExpandedPath){continue}
			// Require the standard relative SYSVOL layout corroborated by
			// the actual configured DFSR subscription. Do not generalize it
			// to another directory tree merely because its names match.
			if !strings.EqualFold(sub.ResolvedPath,adJoinNative(root.ResolvedPath,"domain"))||
				!strings.EqualFold(sub.ExpandedPath,adJoinNative(root.ExpandedPath,"domain")){continue}
			switch {
			case strings.EqualFold(path,adJoinNative(root.ResolvedPath,"sysvol\\"+domain)) &&
				strings.EqualFold(target,sub.ExpandedPath):
				return "sysvol_domain_alias","alias_relationship_candidate_preserve_metadata"
			case strings.EqualFold(path,adJoinNative(root.ResolvedPath,"staging areas\\"+domain)) &&
				strings.EqualFold(target,adJoinNative(root.ExpandedPath,"staging\\domain")):
				return "sysvol_staging_alias","alias_relationship_candidate_preserve_metadata"
			case strings.EqualFold(path,adJoinNative(sub.ResolvedPath,"DfsrPrivate")):
				return "dfsr_private_link","writer_private_state_review_required"
			}
		}
	}
	return unknown,state
}

func observeADJunctions(preview ADFilePreview,read func(string)(adJunctionNames,error))([]ADJunctionObservation,error){
	out:=make([]ADJunctionObservation,0)
	seen:=map[string]bool{}
	for _,issue:=range preview.Issues{
		if issue.ReparseTag==0 || seen[issue.Path]{continue}
		if len(out)>=adMaxReparseObservations{return nil,fmt.Errorf("reparse observation limit exceeded")}
		seen[issue.Path]=true
		o:=ADJunctionObservation{Path:issue.Path,Tag:issue.ReparseTag,Role:"unclassified_reparse_point",State:"reparse_review_required"}
		if issue.ReparseTag==adMountPointTag{
			names,err:=read(issue.Path)
			if err==nil{
				o.SubstituteName,o.PrintName=names.substitute,names.print
				o.TargetPath,err=localADJunctionTarget(names.substitute)
			}
			if err!=nil{o.Diagnostic=err.Error()}else{
				o.Role,o.State=classifyADJunction(preview.Boundary.Candidate,issue.Path,o.TargetPath)
			}
		}
		out=append(out,o)
	}
	return out,nil
}
