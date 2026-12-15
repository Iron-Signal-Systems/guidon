// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use governed by the repository LICENSE.

package recovery

import (
 "bytes"
 "encoding/binary"
 "fmt"
 "io"
 "syscall"
)

// Junctions in this first profile carry exactly a security descriptor
// and mount-point stream. Bound the complete object to those two small
// records. Never send the original mount-point bytes to BackupWrite.
const adRestoreJunctionMaxBytes = (1<<20)+adMaxReparseData+2*adBackupHeaderBytes

type adRestoreJunctionMetadata struct{
 security []byte // original complete BACKUP_SECURITY_DATA record
 descriptor []byte // slice of security body, not a separate allocation
 entry adManifestEntry
}

func readADRestoreJunctionMetadata(src io.Reader,e adManifestEntry,j ADJunctionObservation)(out adRestoreJunctionMetadata,err error){
 if src==nil||e.Kind!="reparse"||e.Source!=j.Path||j.Tag!=adMountPointTag||j.Diagnostic!=""||
 e.Length<2*adBackupHeaderBytes||e.Length>adRestoreJunctionMaxBytes||!validDigest(e.SHA256){
  return out,fmt.Errorf("invalid authenticated junction metadata identity")
 }
 if _,err:=buildADRestoreJunctionBasicInfo(e);err!=nil{return out,err}
 if target,err:=localADJunctionTarget(j.SubstituteName);err!=nil||target!=j.TargetPath{return out,fmt.Errorf("invalid observed junction target")}
 raw,err:=io.ReadAll(io.LimitReader(src,int64(e.Length)+1))
 if err!=nil{clear(raw);return out,err}
 defer clear(raw)
 defer func(){if err!=nil{clear(out.security);out=adRestoreJunctionMetadata{}}}()
 if uint64(len(raw))!=e.Length||digest(raw)!=e.SHA256{return out,fmt.Errorf("junction stream digest mismatch")}
 seenReparse:=false
 for offset:=0;offset<len(raw);{
  if len(raw)-offset<adBackupHeaderBytes{return out,fmt.Errorf("truncated junction stream header")}
  h:=raw[offset:offset+adBackupHeaderBytes]
  id:=binary.LittleEndian.Uint32(h[:4])
  size:=binary.LittleEndian.Uint64(h[8:16])
  if binary.LittleEndian.Uint32(h[16:20])!=0||size>uint64(len(raw)-offset-adBackupHeaderBytes){return out,fmt.Errorf("invalid junction stream range")}
  end:=offset+adBackupHeaderBytes+int(size)
  body:=raw[offset+adBackupHeaderBytes:end]
  switch id{
  case adBackupSecurity:
   if out.security!=nil||size<20||size>1<<20||body[0]!=1||body[3]&0x80==0{return out,fmt.Errorf("invalid junction security descriptor")}
   out.security=append([]byte(nil),raw[offset:end]...)
   out.descriptor=out.security[adBackupHeaderBytes:]
  case adBackupReparse:
   if seenReparse{return out,fmt.Errorf("duplicate junction reparse stream")}
   names,err:=decodeADJunction(body)
   if err!=nil||names.substitute!=j.SubstituteName||names.print!=j.PrintName{return out,fmt.Errorf("junction stream differs from observed relationship")}
   seenReparse=true
  default:return out,fmt.Errorf("junction stream type %d not supported",id)
  }
  offset=end
 }
 if out.security==nil||!seenReparse{return out,fmt.Errorf("required junction streams absent")}
 out.entry=e
 return out,nil
}

// Directory and reparse flags describe the object type, not writable
// attributes. Validate the ordinary-directory projection, then apply
// it to the already reconstructed junction leaf, never to its target.
func buildADRestoreJunctionBasicInfo(e adManifestEntry)(adRestoreBasicInfo,error){
 if e.Kind!="reparse"||e.Attributes&0x410!=0x410{return adRestoreBasicInfo{},fmt.Errorf("directory junction metadata required")}
 e.Kind="directory";e.Attributes &^=0x400
 return buildADRestoreBasicInfo(e)
}

func (m adRestoreJunctionMetadata) restoreSecurity(h syscall.Handle)error{
 // Apply security before installing the reparse point. The original
 // target is never passed to the native writer.
 _,err:=restoreADOrdinaryBackupStream(h,bytes.NewReader(m.security),uint64(len(m.security)),digest(m.security),"directory")
 return err
}

func (m adRestoreJunctionMetadata) finalize(h syscall.Handle)error{
 b,err:=buildADRestoreJunctionBasicInfo(m.entry)
 if err!=nil{return err}
 var info syscall.ByHandleFileInformation
 if err:=syscall.GetFileInformationByHandle(h,&info);err!=nil{return err}
 if info.FileAttributes&0x410!=0x410||info.FileAttributes & ^(adRestoreMutableAttributes|0x410|adRestoreNormalAttribute)!=0{return fmt.Errorf("invalid reconstructed junction attributes")}
 return setADRestoreBasicInfo(h,b)
}

func (m adRestoreJunctionMetadata) verify(h syscall.Handle)error{
 var info syscall.ByHandleFileInformation
 if err:=syscall.GetFileInformationByHandle(h,&info);err!=nil{return err}
 e:=m.entry
 if info.FileAttributes!=e.Attributes||adFiletime(info.CreationTime)!=e.CreationFiletime||
 adFiletime(info.LastAccessTime)!=e.LastAccessFiletime||adFiletime(info.LastWriteTime)!=e.LastWriteFiletime{
  return fmt.Errorf("reconstructed junction basic metadata mismatch")
 }
 sd,err:=readADFullSecurityDescriptor(h)
 if err!=nil{return err}
 defer clear(sd)
 if !bytes.Equal(sd,m.descriptor){return fmt.Errorf("reconstructed junction security descriptor mismatch")}
 return nil
}

// Only callable by an authorized future staging coordinator. Source
// metadata must already be authenticated; relative destination paths
// must come from its validated source-to-staging plan. Held private
// links cannot be passed here. No executable exposes this write path.
func restoreADStagedJunction(root,aliasRelative,targetRelative string,e adManifestEntry,j ADJunctionObservation,src io.Reader)error{
 if j.Role!="sysvol_domain_alias"&&j.Role!="sysvol_staging_alias"||j.State!="alias_relationship_candidate_preserve_metadata"{
  return fmt.Errorf("junction recovery role held or unsupported")
 }
 m,err:=readADRestoreJunctionMetadata(src,e,j)
 if err!=nil{return err}
 defer clear(m.security)
 return createADStagedJunctionInternal(root,aliasRelative,targetRelative,&m)
}
