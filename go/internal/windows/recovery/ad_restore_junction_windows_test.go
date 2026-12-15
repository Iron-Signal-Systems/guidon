// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by the repository LICENSE.

package recovery

import (
 "os"
 "path/filepath"
 "testing"
 "github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

func TestADRestoreJunctionPlan(t *testing.T){
 root:=candidateVolume+"Directory"
 dos:="D:\\Directory"
 c:=ADRecoveryScopeCandidate{
  Host:ad.Identity{DomainDNS:"example.test"},
  DeclaredSets:[]ADDeclaredFileSet{{WriterID:adDFSRWriterClass,Set:ad.VSSFileSet{Path:dos,Recursive:true}}},
  RootObservations:[]ADWriterPathObservation{{DeclaredPath:dos,ExpandedPath:dos,ResolvedPath:root,State:"root_volume_observed"}},
  ConfiguredPaths:[]ADPathCorrelation{{Role:"dfsr_sysvol_root",Path:ADWriterPathObservation{ExpandedPath:dos+"\\domain",ResolvedPath:root+"\\domain",State:"root_volume_observed"}}},
 }
 var entries []adManifestEntry
 var observations []ADJunctionObservation
 for _,v:=range []struct{path,target string}{
  {"sysvol\\example.test",dos+"\\domain"},
  {"staging areas\\example.test",dos+"\\staging\\domain"},
  {"domain\\DfsrPrivate","D:\\System Volume Information\\DFSR\\Private\\other"},
 }{
  path:=root+"\\"+v.path
  role,state:=classifyADJunction(c,path,v.target)
  observations=append(observations,ADJunctionObservation{Path:path,Tag:adMountPointTag,TargetPath:v.target,SubstituteName:"\\??\\"+v.target,Role:role,State:state})
  entries=append(entries,adManifestEntry{Source:path,Kind:"reparse",Attributes:0x410})
 }
 entries=append(entries,
  adManifestEntry{Source:root+"\\domain",Kind:"directory",Attributes:0x10},
  adManifestEntry{Source:root+"\\staging\\domain",Kind:"directory",Attributes:0x10})
 inventory:=ADSnapshotInventory{Preview:ADFilePreview{Boundary:ADRecoveryBoundaryObservation{Candidate:c},Junctions:observations}}
 plan,err:=planADRestoreJunctions(inventory,entries)
 if err!=nil||len(plan)!=3{t.Fatalf("junction plan: %v %v",plan,err)}
 eligible,held:=0,0
 for _,p:=range plan{
  if p.Held{
   if p.Role!="dfsr_private_link"||p.Target!=""{t.Fatal("private target not held")}
   held++;continue
  }
  if p.Role=="sysvol_domain_alias"&&p.Target!=root+"\\domain"{t.Fatal("domain alias mapping mismatch")}
  if p.Role=="sysvol_staging_alias"&&p.Target!=root+"\\staging\\domain"{t.Fatal("staging alias mapping mismatch")}
  eligible++
 }
 if eligible!=2||held!=1{t.Fatal("unexpected junction eligibility")}
 if _,err:=planADRestoreJunctions(inventory,entries[:len(entries)-1]);err==nil{t.Fatal("absent captured target accepted")}
 inventory.Preview.Junctions=observations[:2]
 if _,err:=planADRestoreJunctions(inventory,entries);err==nil{t.Fatal("unplanned reparse accepted")}
}

func TestADRestoreJunctionTargetPolicy(t *testing.T){
 for _,s:=range []string{"..\\outside","C:\\outside","\\\\server\\share","dir\\..\\outside","dir\\NUL.txt","dir\\COM1","dir\\bad:stream","dir\\tail.","dir\\tail ","dir//other"}{
  if err:=validateADRestoreJunctionRelative(s);err==nil{t.Fatalf("unsafe staging path accepted: %q",s)}
 }
 target:="D:\\GuidonStage\\domain"
 raw,err:=encodeADRestoreJunction(target)
 if err!=nil{t.Fatal(err)}
 names,err:=decodeADJunction(raw)
 if err!=nil||names.substitute!="\\??\\"+target||names.print!=target{t.Fatalf("native buffer round trip: %v %v",names,err)}
 if _,err:=encodeADRestoreJunction("D:\\Stage\\..\\outside");err==nil{t.Fatal("invalid target accepted")}
}

func TestADNativeRestoreJunctions(t *testing.T){
 if os.Getenv("GUIDON_AD_NATIVE_RESTORE_FIXTURES")!="1"{t.Skip("explicit native restore fixture acceptance required")}
 root:=t.TempDir()
 for _,rel:=range []string{"domain","staging\\domain","sysvol","staging areas"}{
  if err:=os.MkdirAll(filepath.Join(root,rel),0700);err!=nil{t.Fatal(err)}
 }
 for _,v:=range []struct{alias,target,body string}{
  {"sysvol\\example.test","domain","synthetic domain sentinel"},
  {"staging areas\\example.test","staging\\domain","synthetic staging sentinel"},
 }{
  if err:=os.WriteFile(filepath.Join(root,v.target,"sentinel.txt"),[]byte(v.body),0600);err!=nil{t.Fatal(err)}
  aliasPath:=filepath.Join(root,v.alias)
  if err:=createADStagedJunction(root,v.alias,v.target);err!=nil{t.Fatal(err)}
  // Remove the junction leaf before the temp directory cleanup.
  t.Cleanup(func(){if err:=os.Remove(aliasPath);err!=nil{t.Error(err)}})
  names,err:=readADJunctionAtPath(aliasPath)
  if err!=nil||names.substitute!="\\??\\"+filepath.Join(root,v.target){t.Fatalf("junction leaf readback: %v %v",names,err)}
  // Following this specific synthetic link is safe: both target and
  // contents were created within the fixture, not read from AD.
  b,err:=os.ReadFile(filepath.Join(aliasPath,"sentinel.txt"))
  if err!=nil||string(b)!=v.body{t.Fatal("mapped synthetic target mismatch",err)}
  if err:=createADStagedJunction(root,v.alias,v.target);err==nil{t.Fatal("existing alias replaced")}
 }
 for _,v:=range []struct{alias,target string}{
  {"unsafe","..\\outside"},
  {"unsafe","missing"},
  {"unsafe","sysvol\\example.test"},
  {"sysvol\\example.test\\unsafe","staging\\domain"},
  {"domain\\unsafe","domain"},
 }{
  if err:=createADStagedJunction(root,v.alias,v.target);err==nil{t.Fatal("unsafe junction reconstruction accepted")}
 }
 t.Log("JUNCTION_FIXTURE_PASS aliases=2 mapped_targets=2 no_original_target_replay=true")
}
