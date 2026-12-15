// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by the repository LICENSE.

package recovery

import (
 "fmt"
 "sort"
 "strings"
)

// Internal source-to-staging plan. Source volume GUIDs are namespaces,
// never paths that the restore coordinator opens on the running machine.
// Scaffold directories have no captured metadata and are not represented
// as restored source objects.
type adStageDirectory struct {
 Relative string
 Entry *adManifestEntry
}
type adStageFileGroup struct {
 Primary adManifestEntry
 Relative string
 Aliases []string
}
type adStageJunction struct {
 Entry adManifestEntry
 Observation ADJunctionObservation
 Relative,TargetRelative string
}
type adStagePlan struct {
 Directories []adStageDirectory
 Files []adStageFileGroup
 Junctions []adStageJunction
 HeldJunctions int
}

func adStageRelative(source string)(string,error){
 if err:=validateADManifestPath(source);err!=nil{return "",err}
 relative:="Volume-"+source[11:47]+"\\"+source[49:]
 if err:=validateADRestoreJunctionRelative(relative);err!=nil{return "",err}
 return relative,nil
}

// This planner is shared by future authenticated package execution and
// synthetic fixture execution. It never creates a directory or opens a
// source path. All required parent directories are enumerated explicitly.
func buildADStagePlan(entries []adManifestEntry,inventory ADSnapshotInventory)(out adStagePlan,err error){
 if _,_,_,err:=planADRestoreTree(entries);err!=nil{return out,err}
 groups,err:=planADRestoreFileGroups(entries)
 if err!=nil{return out,err}
 links,err:=planADRestoreJunctions(inventory,entries)
 if err!=nil{return out,err}
 dirs:=map[string]*adManifestEntry{}
 objects:=map[string]adManifestEntry{}
 observations:=map[string]ADJunctionObservation{}
 for _,j:=range inventory.Preview.Junctions{observations[j.Path]=j}
 for _,e:=range entries{
  if e.Kind!="file"&&e.Kind!="directory"&&e.Kind!="reparse"{continue}
  relative,err:=adStageRelative(e.Source)
  if err!=nil{return out,err}
  objects[e.Source]=e
  parts:=strings.Split(relative,"\\")
  for i:=1;i<len(parts);i++{
   parent:=strings.Join(parts[:i],"\\")
   if _,ok:=dirs[parent];!ok{dirs[parent]=nil}
  }
  if e.Kind=="directory"{
   if _,err:=buildADRestoreBasicInfo(e);err!=nil{return out,err}
   copy:=e
   dirs[relative]=&copy
  }
 }
 for rel,e:=range dirs{out.Directories=append(out.Directories,adStageDirectory{rel,e})}
 // Parents first for creation; finalization traverses this in reverse.
 sort.Slice(out.Directories,func(i,j int)bool{
  a,b:=out.Directories[i].Relative,out.Directories[j].Relative
  x,y:=strings.Count(a,"\\"),strings.Count(b,"\\")
  if x!=y{return x<y};return a<b
 })
 for _,g:=range groups{
  rel,err:=adStageRelative(g.Primary.Source)
  if err!=nil{return out,err}
  row:=adStageFileGroup{Primary:g.Primary,Relative:rel}
  for _,a:=range g.Aliases{
   alias,err:=adStageRelative(a.Source)
   if err!=nil{return out,err}
   row.Aliases=append(row.Aliases,alias)
  }
  out.Files=append(out.Files,row)
 }
 for _,j:=range links{
  if j.Held{out.HeldJunctions++;continue}
  e:=objects[j.Source]
  if _,err:=buildADRestoreJunctionBasicInfo(e);err!=nil{return out,err}
  alias,err:=adStageRelative(j.Source)
  if err!=nil{return out,err}
  target,err:=adStageRelative(j.Target)
  if err!=nil{return out,err}
  out.Junctions=append(out.Junctions,adStageJunction{e,observations[j.Source],alias,target})
 }
 if len(out.Directories)==0{return out,fmt.Errorf("no staged filesystem objects")}
 return out,nil
}
