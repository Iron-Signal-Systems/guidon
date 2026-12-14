// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// The plan accounts for observed source objects, not for all data AD
// requires to restore. Preserve exact path spellings and every owning
// declaration. Hard-linked names remain distinct restore entries.
type adSnapshotObjectPlan struct {
	Path string `json:"path"`
	Kind string `json:"kind"`
	Declarations []uint32 `json:"declarations"`
}

type adSnapshotCapturePlan struct {
	Objects []adSnapshotObjectPlan `json:"objects"`
	Review []string `json:"review"`
	State string `json:"state"`
}

// The first capture candidate allows only the identified standard DFSR
// directory junctions, captured as leaves. The private link is not proof
// of coverage of its target. Do not promote the result to restore-ready.
func buildADSnapshotCapturePlan(inventory ADSnapshotInventory)(adSnapshotCapturePlan,error){
	var out adSnapshotCapturePlan
	p:=inventory.Preview
	c:=p.Boundary.Candidate
	if (inventory.State!="snapshot_inventory_observed_coverage_unverified"&&inventory.State!="snapshot_inventory_review_required")||
		p.State!=inventory.State||inventory.CaptureState!="not_performed"||p.CaptureState!="not_performed"||
		c.State!="candidate_only_coverage_unverified"||len(c.Blockers)!=0||
		(p.Boundary.State!="mounted_folder_boundaries_observed"&&p.Boundary.State!="no_recursive_roots_declared")||
		c.SnapshotExclusionState!="observed_writers_enumerated_matching_unverified"||
		len(c.DeclaredSets)==0||len(c.DeclaredSets)>65536{
		return out,fmt.Errorf("snapshot inventory has unresolved scope or mount boundaries")
	}
	roots:=map[string]ADWriterPathObservation{}
	for _,r:=range c.RootObservations{
		if _,ok:=roots[r.DeclaredPath];ok{return out,fmt.Errorf("duplicate declaration root")}
		roots[r.DeclaredPath]=r
	}
	for _,d:=range c.DeclaredSets{
		r,ok:=roots[d.Set.Path]
		if !ok||r.State!="root_volume_observed"||d.Set.AlternateLocation!=""{return out,fmt.Errorf("unresolved or alternate declaration root")}
	}
	objects:=map[string]*adSnapshotObjectPlan{}
	owners:=map[string]map[uint32]bool{}
	// Case variants are held rather than assuming the source directory
	// uses case-insensitive name semantics.
	folded:=map[string]string{}
	represented:=make([]bool,len(c.DeclaredSets))
	add:=func(path,kind string,index int)error{
		if index<0||index>=len(c.DeclaredSets){return fmt.Errorf("invalid inventory declaration index")}
		if err:=validateADManifestPath(path);err!=nil{return err}
		d:=c.DeclaredSets[index]
		root:=roots[d.Set.Path].ResolvedPath
		target:=path
		if kind!="directory"{
			var err error
			target,_,err=splitADNativeFile(path)
			if err!=nil{return err}
		}
		if !rootRelated(root,target,d.Set.Recursive){return fmt.Errorf("inventory object outside declaration root")}
		k:=strings.ToUpper(path)
		if old,ok:=folded[k];ok&&old!=path{return fmt.Errorf("ambiguous case-variant inventory paths")}
		folded[k]=path
		row,ok:=objects[path]
		if !ok{
			if len(objects)>=adManifestMaxEntries-1{return fmt.Errorf("snapshot object limit exceeded")}
			row=&adSnapshotObjectPlan{Path:path,Kind:kind}
			objects[path]=row
			owners[path]=map[uint32]bool{}
		}else if row.Kind!=kind{return fmt.Errorf("conflicting inventory object types")}
		owners[path][uint32(index)]=true
		if kind!="directory"{represented[index]=true}
		return nil
	}
	for _,d:=range p.Directories{if err:=add(d.Path,"directory",d.DeclarationIndex);err!=nil{return out,err}}
	for _,f:=range p.Matches{
		if f.ExclusionState!="no_observed_exclusion_match"||len(f.ExclusionIndices)!=0||f.Attributes&(0x10|0x400)!=0{
			return out,fmt.Errorf("unresolved file exclusion or object type")
		}
		if err:=add(f.Path,"file",f.DeclarationIndex);err!=nil{return out,err}
	}
	// Reparse observations are read from the shadow, not the live preview.
	// Retain only the known SYSVOL layout, never resolve/open the target.
	links:=map[string]ADJunctionObservation{}
	for _,j:=range p.Junctions{
		if _,ok:=links[j.Path];ok{return out,fmt.Errorf("duplicate snapshot junction observation")}
		if j.Tag!=adMountPointTag||j.Diagnostic!=""||j.TargetPath==""{return out,fmt.Errorf("unresolved snapshot reparse point")}
		target,err:=localADJunctionTarget(j.SubstituteName)
		if err!=nil||target!=j.TargetPath{return out,fmt.Errorf("invalid snapshot junction target evidence")}
		role,state:=classifyADJunction(c,j.Path,target)
		if role!=j.Role||state!=j.State||(role!="sysvol_domain_alias"&&role!="sysvol_staging_alias"&&role!="dfsr_private_link"){
			return out,fmt.Errorf("unreviewed snapshot junction relationship")
		}
		links[j.Path]=j
	}
	used:=map[string]bool{}
	for _,r:=range p.ReparseObjects{
		j,ok:=links[r.Path]
		if !ok||r.Tag!=j.Tag{return out,fmt.Errorf("snapshot reparse ownership without matching observation")}
		if r.DeclarationIndex<0||r.DeclarationIndex>=len(c.DeclaredSets){return out,fmt.Errorf("invalid reparse declaration index")}
		d:=c.DeclaredSets[r.DeclarationIndex]
		if d.WriterID!=adDFSRWriterClass||!d.Set.Recursive||d.Set.Filespec!="*"{return out,fmt.Errorf("unreviewed reparse declaration scope")}
		if err:=add(r.Path,"reparse",r.DeclarationIndex);err!=nil{return out,err}
		used[r.Path]=true
	}
	for _,i:=range p.Issues{
		if !used[i.Path]||i.ReparseTag!=adMountPointTag||
			(i.Reason!="recursive_reparse_boundary_not_traversed"&&i.Reason!="matched_reparse_point_not_traversed"){
			return out,fmt.Errorf("unresolved snapshot enumeration issue: %s",i.Reason)
		}
	}
	for path,j:=range links{
		if !used[path]{return out,fmt.Errorf("snapshot junction without declaration ownership")}
		if j.Role=="dfsr_private_link"{out.Review=append(out.Review,"DFSR private target recovery coverage not established")}
	}
	for _,ok:=range represented{if !ok{return out,fmt.Errorf("declaration has no captured object")}}
	// Every ordinary file/leaf has its enumerated parent represented.
	// Root ancestors outside declared scope remain a restore review item.
	for _,row:=range objects{
		if row.Kind!="directory"{
			parent,_,err:=splitADNativeFile(row.Path)
			if err!=nil{return out,err}
			if p,ok:=objects[parent];!ok||p.Kind!="directory"{return out,fmt.Errorf("inventory object parent not enumerated")}
		}
		for d:=range owners[row.Path]{row.Declarations=append(row.Declarations,d)}
		sort.Slice(row.Declarations,func(i,j int)bool{return row.Declarations[i]<row.Declarations[j]})
		out.Objects=append(out.Objects,*row)
	}
	if len(out.Objects)==0{return out,fmt.Errorf("empty snapshot capture plan")}
	sort.Slice(out.Objects,func(i,j int)bool{return out.Objects[i].Path<out.Objects[j].Path})
	sort.Strings(out.Review)
	out.State="observed_inventory_accounted_coverage_unverified"
	return out,nil
}

// Match exact path, type and ownership against the manifest independently
// of the byte-range verifier. No file may be omitted or silently duplicated.
func matchADSnapshotManifest(plan adSnapshotCapturePlan,entries []adManifestEntry)error{
	if plan.State!="observed_inventory_accounted_coverage_unverified"||len(plan.Objects)==0{return fmt.Errorf("invalid snapshot capture plan")}
	want:=map[string]adSnapshotObjectPlan{}
	for _,o:=range plan.Objects{
		if _,ok:=want[o.Path];ok{return fmt.Errorf("duplicate planned object")}
		want[o.Path]=o
	}
	for _,e:=range entries{
		switch e.Kind{case "file","directory","reparse":default:continue}
		o,ok:=want[e.Source]
		if !ok||o.Kind!=e.Kind||len(o.Declarations)!=len(e.Declarations){return fmt.Errorf("unplanned or mismatched manifest object")}
		for i,d:=range o.Declarations{if d!=e.Declarations[i]{return fmt.Errorf("manifest declaration ownership mismatch")}}
		delete(want,e.Source)
	}
	if len(want)!=0{return fmt.Errorf("required snapshot objects absent from manifest")}
	return nil
}

// One synchronous pass streams the reviewed inventory into the existing
// writer. A failure poisons the package. The encrypted snapshot inventory
// is retained for independent review; this is not VSS execution authority.
func (w *adPackageWriter)addSnapshotInventory(r *adShadowReader,inventory ADSnapshotInventory,maxObjectBytes uint64)(out adSnapshotCapturePlan,err error){
	stage:="shadow_capture_plan"
	defer func(){if err!=nil{w.abort();err=wrapADShadowStage(stage,err)}}()
	if w.failed||w.finished{return out,fmt.Errorf("AD package not writable")}
	out,err=buildADSnapshotCapturePlan(inventory)
	if err!=nil{return out,err}
	if r==nil||maxObjectBytes==0||maxObjectBytes>adEnvelopeMaxBytes{return out,fmt.Errorf("invalid snapshot capture inputs")}
	stage="shadow_capture_mapping"
	for _,o:=range out.Objects{
		if _,_,err:=r.path(o.Path);err!=nil{return out,err}
	}
	for _,s:=range r.sources{if s.SetID!=w.manifest.SnapshotSetID{return out,fmt.Errorf("snapshot reader set differs from package")}}
	stage="shadow_capture_object_package"
	for _,o:=range out.Objects{
		if err:=w.addShadowObject(r,o.Path,o.Kind,o.Declarations,maxObjectBytes);err!=nil{return out,err}
	}
	stage="shadow_capture_manifest_match"
	if err:=matchADSnapshotManifest(out,w.manifest.Entries);err!=nil{return out,err}
	stage="shadow_capture_inventory_metadata"
	b,err:=json.Marshal(inventory)
	if err!=nil{return out,err}
	defer clear(b)
	if err:=w.addMetadata("snapshot_inventory","snapshot_inventory",b);err!=nil{return out,err}
	return out,nil
}
