// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

const (
	adPreviewMaxEntries = 100000
	adPreviewMaxQueries = 16384
	adPreviewMaxDepth = 64
	adPreviewMaxMatches = 100000
	adPreviewMaxExclusionChecks = 1000000
)

type adPreviewEntry struct {
	Name string
	Attributes uint32
	ReparseTag uint32
	Size uint64
}

func (e adPreviewEntry) directory() bool { return e.Attributes&syscall.FILE_ATTRIBUTE_DIRECTORY != 0 }
func (e adPreviewEntry) reparse() bool { return e.Attributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 }

// ADPreviewMatch preserves the declaration index so overlapping writers and
// components do not erase ownership. It is not a captured file or manifest.
type ADPreviewMatch struct {
	DeclarationIndex int `json:"declaration_index"`
	Path string `json:"path"`
	SizeBytes uint64 `json:"size_bytes"`
	Attributes uint32 `json:"attributes"`
	ExclusionState string `json:"exclusion_state"`
	ExclusionIndices []int `json:"exclusion_indices,omitempty"`
}

// ADPreviewDirectory retains each visited ordinary directory, including empty
// directories. A visited directory is not necessarily a required restore entry.
type ADPreviewDirectory struct {
	DeclarationIndex int `json:"declaration_index"`
	Path string `json:"path"`
}

// ADPreviewReparse retains exact enumeration ownership without following a link.
type ADPreviewReparse struct {
	DeclarationIndex int `json:"declaration_index"`
	Path string `json:"path"`
	Tag uint32 `json:"tag"`
}

// ADPreviewExclusion preserves writer-wide and snapshot-level declarations
// separately. Neither kind is an instruction to delete anything.
type ADPreviewExclusion struct {
	WriterID string `json:"writer_id"`
	InstanceID string `json:"instance_id"`
	Kind string `json:"kind"`
	Set ad.VSSFileSet `json:"set"`
	Root ADWriterPathObservation `json:"root"`
}

// ADPreviewIssue records an incomplete observation without claiming coverage.
type ADPreviewIssue struct {
	Path string `json:"path"`
	Reason string `json:"reason"`
	ReparseTag uint32 `json:"reparse_tag,omitempty"`
}

// ADFilePreview is a live metadata-only preview. The authoritative backup
// list must be enumerated from a coordinated shadow copy, not this result.
// https://learn.microsoft.com/windows/win32/vss/generating-a-backup-set
type ADFilePreview struct {
	ObservedUTC time.Time `json:"observed_utc"`
	Boundary ADRecoveryBoundaryObservation `json:"boundary"`
	Matches []ADPreviewMatch `json:"matches"`
	Directories []ADPreviewDirectory `json:"directories"`
	ReparseObjects []ADPreviewReparse `json:"reparse_objects,omitempty"`
	Exclusions []ADPreviewExclusion `json:"exclusions"`
	Issues []ADPreviewIssue `json:"issues"`
	Junctions []ADJunctionObservation `json:"junction_observations,omitempty"`
	Queries int `json:"directory_queries"`
	EntriesObserved int `json:"entries_observed"`
	State string `json:"state"`
	CoverageState string `json:"coverage_state"`
	CaptureState string `json:"capture_state"`
}

type adPreviewQueryKey struct { directory, spec string }

type adPreviewQueryResult struct {
	entries []adPreviewEntry
	err error
}

type adPreviewScan struct {
	read func(string, string, int) ([]adPreviewEntry, error)
	cache map[adPreviewQueryKey]adPreviewQueryResult
	queries, entries int
	deadline time.Time
}

func newADPreviewScan(read func(string, string, int) ([]adPreviewEntry, error)) *adPreviewScan {
	return &adPreviewScan{read: read, cache: make(map[adPreviewQueryKey]adPreviewQueryResult), deadline: time.Now().Add(2*time.Minute)}
}

func validateADFileSpec(spec string) error {
	if spec == "" || spec == "." || spec == ".." || len(spec) > 1024 ||
		strings.ContainsAny(spec, "\\/:<>|\"") || strings.ContainsRune(spec, 0) {
		return fmt.Errorf("unsupported filename specification")
	}
	return nil
}

func validateADEntryName(name string) error {
	if name == "" || name == "." || name == ".." || len(name) > 1024 ||
		strings.ContainsAny(name, "\\/:*?<>|\"") || strings.ContainsRune(name, 0) {
		return fmt.Errorf("invalid directory entry name")
	}
	return nil
}

func adJoinNative(dir, name string) string { return strings.TrimRight(dir, "\\")+"\\"+name }

func (s *adPreviewScan) query(dir, spec string) ([]adPreviewEntry, error) {
	if err := validateADFileSpec(spec); err != nil { return nil, err }
	if _, err := guidRoot(dir); err != nil { return nil, err }
	key := adPreviewQueryKey{dir, spec}
	if v, ok := s.cache[key]; ok { return v.entries, v.err }
	if s.queries >= adPreviewMaxQueries || s.entries >= adPreviewMaxEntries || time.Now().After(s.deadline) {
		return nil, fmt.Errorf("AD preview observation budget exhausted")
	}
	s.queries++
	entries, err := s.read(dir, spec, adPreviewMaxEntries-s.entries)
	if len(entries) > adPreviewMaxEntries-s.entries {
		return nil, fmt.Errorf("native enumeration exceeded entry budget")
	}
	s.entries += len(entries)
	if err == nil {
		seen := make(map[string]bool)
		for _, e := range entries {
			if e2 := validateADEntryName(e.Name); e2 != nil || seen[e.Name] {
				err = fmt.Errorf("invalid or duplicate directory result")
				break
			}
			seen[e.Name] = true
		}
	}
	if err == nil {
		sort.Slice(entries, func(i,j int) bool { return entries[i].Name < entries[j].Name })
	} else {
		// Never use a partial directory query as a complete match result.
		entries = nil
	}
	s.cache[key] = adPreviewQueryResult{entries,err}
	return entries, err
}

func (s *adPreviewScan) walk(dir string, spec string, recursive bool, depth int, index int, out *ADFilePreview) error {
	if depth > adPreviewMaxDepth { return fmt.Errorf("recursive preview depth exceeded") }
	if time.Now().After(s.deadline) { return fmt.Errorf("AD preview time budget exhausted") }
	matched, err := s.query(dir, spec)
	if err != nil { return err }
	if len(out.Directories)>=adPreviewMaxMatches { return fmt.Errorf("AD preview directory limit exceeded") }
	out.Directories=append(out.Directories,ADPreviewDirectory{DeclarationIndex:index,Path:dir})
	for _, e := range matched {
		path := adJoinNative(dir,e.Name)
		if e.reparse() {
			// Also record non-directory reparse points, including cloud files.
			if !recursive || !e.directory() {
				if len(out.ReparseObjects)>=adPreviewMaxMatches{return fmt.Errorf("reparse object limit exceeded")}
				out.ReparseObjects=append(out.ReparseObjects,ADPreviewReparse{index,path,e.ReparseTag})
				out.Issues = append(out.Issues, ADPreviewIssue{path,"matched_reparse_point_not_traversed",e.ReparseTag})
			}
			continue
		}
		if e.directory() { continue }
		if len(out.Matches) >= adPreviewMaxMatches { return fmt.Errorf("AD preview match limit exceeded") }
		out.Matches = append(out.Matches, ADPreviewMatch{DeclarationIndex:index, Path:path, SizeBytes:e.Size, Attributes:e.Attributes, ExclusionState:"not_evaluated"})
	}
	if !recursive { return nil }
	children, err := s.query(dir,"*")
	if err != nil { return err }
	for _, e := range children {
		if !e.directory() { continue }
		child := adJoinNative(dir,e.Name)
		if e.reparse() {
			if len(out.ReparseObjects)>=adPreviewMaxMatches{return fmt.Errorf("reparse object limit exceeded")}
			out.ReparseObjects=append(out.ReparseObjects,ADPreviewReparse{index,child,e.ReparseTag})
			out.Issues = append(out.Issues, ADPreviewIssue{child,"recursive_reparse_boundary_not_traversed",e.ReparseTag})
			continue
		}
		if err := s.walk(child,spec,true,depth+1,index,out); err != nil { return err }
	}
	return nil
}

func splitADNativeFile(path string) (dir, name string, err error) {
	if _, err := guidRoot(path); err != nil { return "", "", err }
	i := strings.LastIndex(path,"\\")
	if i < 48 || i == len(path)-1 { return "", "", fmt.Errorf("invalid native file path") }
	dir = path[:i]
	if i == 48 { dir = path[:49] }
	name = path[i+1:]
	return dir, name, validateADEntryName(name)
}

// evaluateADPreviewExclusions checks requester-side backup exclusions only.
// IVssCreateWriterMetadata::AddExcludeFiles applies to the declaring writer.
// AddExcludeFilesFromSnapshot instead requests provider-side removal during
// snapshot creation. Preserve those declarations as evidence, but do not
// reinterpret them as requester-side backup exclusions. The authoritative
// capture list is enumerated after DoSnapshotSet, never from the live preview.
// https://learn.microsoft.com/windows/win32/vss/generating-a-backup-set
// https://learn.microsoft.com/windows/win32/api/vswriter/nf-vswriter-ivsscreatewritermetadataex-addexcludefilesfromsnapshot
// Unresolved applicable writer exclusions and actual matches remain held.
func evaluateADPreviewExclusions(out *ADFilePreview, scan *adPreviewScan) error {
	checks := 0
	for i := range out.Matches {
		m := &out.Matches[i]
		if m.DeclarationIndex < 0 || m.DeclarationIndex >= len(out.Boundary.Candidate.DeclaredSets) {
			return fmt.Errorf("invalid match declaration")
		}
		d := out.Boundary.Candidate.DeclaredSets[m.DeclarationIndex]
		dir,name,err := splitADNativeFile(m.Path)
		if err != nil { return err }
		m.ExclusionIndices = nil // recompute; do not retain stale observations
		m.ExclusionState = "no_observed_exclusion_match"
		if out.Boundary.Candidate.SnapshotExclusionState != "observed_writers_enumerated_matching_unverified" {
			m.ExclusionState = "exclusion_review_required"
		}
		for j,x := range out.Exclusions {
			checks++
			if checks > adPreviewMaxExclusionChecks || time.Now().After(scan.deadline) {
				return fmt.Errorf("AD preview exclusion evaluation budget exhausted")
			}
			switch x.Kind {
			case "snapshot_exclude":
				// Snapshot optimizer metadata is retained in out.Exclusions and
				// the signed scope. It is not an instruction to the requester.
				continue
			case "writer_exclude":
				if !strings.EqualFold(x.InstanceID,d.InstanceID) { continue }
			default:
				return fmt.Errorf("unknown AD exclusion kind")
			}
			if x.Root.State != "root_volume_observed" {
				m.ExclusionState = "exclusion_review_required"
				continue
			}
			// Case-folded containment is conservative. A case mismatch
			// itself is not evidence that an exclusion applies.
			if !rootRelated(x.Root.ResolvedPath,dir,x.Set.Recursive) {
				if rootRelated(strings.ToUpper(x.Root.ResolvedPath),strings.ToUpper(dir),x.Set.Recursive) {
					m.ExclusionState = "exclusion_review_required"
				}
				continue
			}
			entries,err := scan.query(dir,x.Set.Filespec)
			if err != nil {
				m.ExclusionState = "exclusion_review_required"
				continue
			}
			for _,e := range entries {
				if e.Name == name {
					m.ExclusionIndices = append(m.ExclusionIndices,j)
					// Retain the file as evidence; never silently drop it.
					m.ExclusionState = "exclusion_review_required"
					break
				}
			}
		}
	}
	return nil
}

// InspectADFilePreview never reads file contents, creates a snapshot, or
// opens a recovery destination. Live state can change between queries.
func InspectADFilePreview() (ADFilePreview,error) {
	boundary,err := InspectADRecoveryBoundaries()
	if err != nil { return ADFilePreview{},err }
	out,err := buildADFilePreview(boundary,expandSourcePath,resolveSource,readADPreviewDirectory)
	if err != nil { return ADFilePreview{},err }
	out.Junctions,err = observeADJunctions(out,readADJunction)
	if err != nil { return ADFilePreview{},err }
	out.ObservedUTC = time.Now().UTC()
	return out,nil
}

func buildADFilePreview(boundary ADRecoveryBoundaryObservation, expand func(string)(string,error), resolve func(string)(string,string,error), read func(string,string,int)([]adPreviewEntry,error)) (ADFilePreview,error) {
	out := ADFilePreview{Boundary:boundary, Matches:make([]ADPreviewMatch,0), Directories:make([]ADPreviewDirectory,0), Exclusions:make([]ADPreviewExclusion,0), Issues:make([]ADPreviewIssue,0),
		State:"live_file_preview_observed",CoverageState:"not_established",CaptureState:"not_performed"}
	scan := newADPreviewScan(read)
	candidate := boundary.Candidate
	roots := make(map[string]ADWriterPathObservation)
	for _,r := range candidate.RootObservations { roots[r.DeclaredPath]=r }
	addExclusions := func(writer,instance,kind string, sets []ad.VSSFileSet) error {
		for _,set := range sets {
			if len(out.Exclusions)>=65536 { return fmt.Errorf("exclusion declaration limit exceeded") }
			r,ok := roots[set.Path]
			if !ok {
				if len(roots)>=4096 { return fmt.Errorf("preview root limit exceeded") }
				r=observeADWriterRoot(set.Path,expand,resolve)
				roots[set.Path]=r
			}
			out.Exclusions=append(out.Exclusions,ADPreviewExclusion{writer,instance,kind,set,r})
		}
		return nil
	}
	for _,w := range candidate.SelectedWriters {
		if w.Details==nil {return out,fmt.Errorf("missing selected metadata")}
		if err:=addExclusions(w.WriterID,w.InstanceID,"writer_exclude",w.Details.ExcludeFileSets);err!=nil{return out,err}
	}
	for _,w := range candidate.SnapshotExclusionWriters {
		if err:=addExclusions(w.WriterID,w.InstanceID,"snapshot_exclude",w.FileSets);err!=nil{return out,err}
	}
	scanADDeclaredSets(&out,roots,scan)
	return out,nil
}

func scanADDeclaredSets(out *ADFilePreview,roots map[string]ADWriterPathObservation,scan *adPreviewScan){
	candidate:=out.Boundary.Candidate
	boundary:=out.Boundary
	for i,d := range candidate.DeclaredSets {
		root,ok:=roots[d.Set.Path]
		if !ok || root.State!="root_volume_observed" {
			out.Issues=append(out.Issues,ADPreviewIssue{Path:d.Set.Path,Reason:"source_root_unresolved"})
			continue
		}
		if d.Set.AlternateLocation!="" {
			out.Issues=append(out.Issues,ADPreviewIssue{Path:d.Set.Path,Reason:"alternate_source_semantics_unreviewed"})
			continue
		}
		before:=len(out.Matches)
		if err:=scan.walk(root.ResolvedPath,d.Set.Filespec,d.Set.Recursive,0,i,out);err!=nil {
			out.Issues=append(out.Issues,ADPreviewIssue{Path:d.Set.Path,Reason:err.Error()})
		} else if len(out.Matches)==before {
			out.Issues=append(out.Issues,ADPreviewIssue{Path:d.Set.Path,Reason:"no_ordinary_file_match_observed"})
		}
	}
	if err:=evaluateADPreviewExclusions(out,scan);err!=nil {
		out.Issues=append(out.Issues,ADPreviewIssue{Reason:err.Error()})
	}
	out.Queries,out.EntriesObserved=scan.queries,scan.entries
	if len(out.Issues)>0 || candidate.State=="candidate_blocked" || boundary.State=="boundary_review_required" {
		out.State="live_file_preview_review_required"
	}
	for _,m:=range out.Matches {
		if m.ExclusionState!="no_observed_exclusion_match" {out.State="live_file_preview_review_required";break}
	}
}

// readADPreviewDirectory uses Windows' own wildcard enumeration rather than
// Go glob semantics. A directory metadata handle denies deletion while the
// query runs. Opening the leaf itself with OPEN_REPARSE_POINT refuses links.
// Ancestor replacement races on live storage are not ruled out; this is
// not a secure snapshot traversal or an authorization boundary.
// https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-findfirstfilew
func readADPreviewDirectory(dir,spec string,limit int) (out []adPreviewEntry,err error) {
	if err:=validateADFileSpec(spec);err!=nil{return nil,err}
	if _,err:=guidRoot(dir);err!=nil{return nil,err}
	return readADDirectoryAtPath(dir,spec,limit)
}

// Internal native enumeration primitive. Only the live GUID reader or
// validated snapshot reader may supply its path.
func readADDirectoryAtPath(dir,spec string,limit int)(out []adPreviewEntry,err error){
	if err:=validateADFileSpec(spec);err!=nil{return nil,err}
	p,err:=syscall.UTF16PtrFromString(dir)
	if err!=nil{return nil,err}
	h,err:=syscall.CreateFile(p,0x80,syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,nil,syscall.OPEN_EXISTING,syscall.FILE_FLAG_BACKUP_SEMANTICS|0x00200000,0)
	if err!=nil{return nil,fmt.Errorf("open directory metadata: %w",err)}
	defer func(){err=errors.Join(err,syscall.CloseHandle(h))}()
	var info syscall.ByHandleFileInformation
	if err:=syscall.GetFileInformationByHandle(h,&info);err!=nil{return nil,err}
	if info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY==0 || info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT!=0 {
		return nil,fmt.Errorf("source is not an ordinary directory")
	}
	search,err:=syscall.UTF16PtrFromString(adJoinNative(dir,spec))
	if err!=nil{return nil,err}
	var data syscall.Win32finddata
	f,err:=syscall.FindFirstFile(search,&data)
	if err!=nil {
		if errors.Is(err,syscall.ERROR_FILE_NOT_FOUND){return []adPreviewEntry{},nil}
		return nil,err
	}
	defer func(){err=errors.Join(err,syscall.FindClose(f))}()
	for {
		name,e:=nativeString(data.FileName[:])
		if e!=nil{return nil,e}
		if name!="." && name!=".." {
			if len(out)>=limit{return nil,fmt.Errorf("directory result budget exceeded")}
			out=append(out,adPreviewEntry{Name:name,Attributes:data.FileAttributes,ReparseTag:data.Reserved0,Size:uint64(data.FileSizeHigh)<<32|uint64(data.FileSizeLow)})
		}
		if e:=syscall.FindNextFile(f,&data);e!=nil {
			if errors.Is(e,adNoMoreFiles){break}
			return nil,e
		}
	}
	return out,nil
}
