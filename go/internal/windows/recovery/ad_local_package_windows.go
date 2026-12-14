// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"time"
)

const (
	adLocalDataName="data.gad"
	adLocalManifestName="manifest.gad"
	adLocalReceiptName="receipt.json"
	adLocalSignatureName="receipt.sig"
	adLocalCommitName="commit.json"
)

// The directory has a permanent operation identity. It is never renamed,
// overwritten, reused or removed by the writer. Incomplete directories
// remain held. Only an independently verified commit may be considered
// for further recovery eligibility checks.
type adLocalPackage struct{
	root,path,operation string
	rootHandle,dirHandle syscall.Handle
	data,manifest *os.File
	writer *adPackageWriter
	failed,committed bool
}

type adLocalCommit struct{
	Schema string `json:"schema"`
	OperationID string `json:"operation_id"`
	ReceiptSHA256 string `json:"receipt_sha256"`
	SignatureSHA256 string `json:"signature_sha256"`
	State string `json:"state"`
}

type adLocalPublicationEvidence struct{
	OperationID string
	ReceiptSHA256 string
	CommitSHA256 string
	State string
}

// Open a directory without following its leaf, denying deletion while
// the handle is held. Caller must establish protected parent custody;
// this does not exclude a privileged administrator modifying storage.
func openADLocalDirectory(path string)(syscall.Handle,error){
	p,err:=syscall.UTF16PtrFromString(path)
	if err!=nil{return 0,err}
	handle,err:=syscall.CreateFile(p,0x80,syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,nil,
		syscall.OPEN_EXISTING,syscall.FILE_FLAG_BACKUP_SEMANTICS|0x00200000,0)
	if err!=nil{return 0,err}
	var info syscall.ByHandleFileInformation
	err=syscall.GetFileInformationByHandle(handle,&info)
	if err==nil&&(info.FileAttributes&syscall.FILE_ATTRIBUTE_DIRECTORY==0||info.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT!=0){
		err=fmt.Errorf("local recovery directory is not ordinary")
	}
	if err!=nil{return 0,errors.Join(err,syscall.CloseHandle(handle))}
	return handle,nil
}

func adLocalSameVolume(a,b syscall.Handle)error{
	var x,y syscall.ByHandleFileInformation
	if err:=syscall.GetFileInformationByHandle(a,&x);err!=nil{return err}
	if err:=syscall.GetFileInformationByHandle(b,&y);err!=nil{return err}
	if x.VolumeSerialNumber!=y.VolumeSerialNumber{return fmt.Errorf("local recovery path crossed volume")}
	return nil
}

func createADLocalFile(path string)(*os.File,error){
	p,err:=syscall.UTF16PtrFromString(path)
	if err!=nil{return nil,err}
	h,err:=syscall.CreateFile(p,syscall.GENERIC_WRITE,0,nil,syscall.CREATE_NEW,syscall.FILE_ATTRIBUTE_NORMAL|0x00200000,0)
	if err!=nil{return nil,err}
	return os.NewFile(uintptr(h),path),nil
}

// Sync and close are separate error boundaries. Neither alone proves
// directory-entry or volume durability.
func flushADLocalFile(f *os.File)error{
	if f==nil{return fmt.Errorf("missing local recovery file")}
	return errors.Join(f.Sync(),f.Close())
}

// This internal constructor checks the exact signed destination identity
// again immediately before creating anything. Its future caller must
// hold the shared mutex, permanent reservation, complete source/boot
// exclusion and authorized destination ACL/custody. No CLI invokes it.
func createADLocalPackage(job ADCaptureJob,identity adRecoveryManifest,recipientDER []byte,pin string,limit uint64)(*adLocalPackage,error){
	return createADLocalPackageWithHistory(job,identity,recipientDER,pin,limit,adClosedHistory{})
}

func createADLocalPackageWithHistory(job ADCaptureJob,identity adRecoveryManifest,recipientDER []byte,pin string,limit uint64,history adClosedHistory)(*adLocalPackage,error){
	if identity.OperationID!=job.OperationID||identity.ProfileSHA256!=job.ProfileSHA256||identity.ScopeSHA256!=job.ScopeSHA256{
		return nil,fmt.Errorf("local package differs from authorized identity")
	}
	root,err:=driveRoot(job.DestinationDrive)
	if err!=nil||root[:2]!=job.DestinationDrive{return nil,fmt.Errorf("invalid local destination drive")}
	target,err:=inspectVolume(root)
	if err!=nil{return nil,err}
	g,err:=guidRoot(target.VolumeGUID)
	if err!=nil||g!=job.DestinationVolumeGUID{return nil,fmt.Errorf("local destination volume changed")}
	layout,err:=inspectDiskLayout(target.DiskNumber)
	if err!=nil{return nil,err}
	if layout.DiskID!=job.DestinationDiskID{return nil,fmt.Errorf("local destination disk changed")}
	if err:=validateCapacity(target,job.MinimumAvailableBytes);err!=nil{return nil,err}
	if err:=history.checkDestination(g,layout.DiskID,g);err!=nil{return nil,err}
	if err:=verifyADDestinationCustody(g,job.WorkerSID);err!=nil{return nil,err}
	return createADLocalPackageAt(g,identity,recipientDER,pin,limit)
}

// Private native filesystem boundary; tests use an ordinary temporary
// directory. Production callers must use the validated GUID root above.
func createADLocalPackageAt(root string,identity adRecoveryManifest,recipientDER []byte,pin string,limit uint64)(out *adLocalPackage,err error){
	if _,err:=adPackageBinding(identity,pin);err!=nil{return nil,err}
	if _,err:=adEnvelopeRecipient(recipientDER,pin);err!=nil{return nil,err}
	if limit==0||limit>adEnvelopeMaxBytes{return nil,fmt.Errorf("invalid local recovery byte limit")}
	p:=&adLocalPackage{root:root,operation:identity.OperationID}
	defer func(){if err!=nil{err=errors.Join(err,p.close())}}()
	p.rootHandle,err=openADLocalDirectory(root)
	if err!=nil{return nil,err}
	p.path=adJoinNative(root,"Guidon-AD-"+identity.OperationID)
	// Mkdir fails on any existing object. No resume or overwrite.
	if err=os.Mkdir(p.path,0700);err!=nil{return nil,err}
	p.dirHandle,err=openADLocalDirectory(p.path)
	if err!=nil{return nil,err}
	if err=adLocalSameVolume(p.rootHandle,p.dirHandle);err!=nil{return nil,err}
	p.data,err=createADLocalFile(adJoinNative(p.path,adLocalDataName))
	if err!=nil{return nil,err}
	p.manifest,err=createADLocalFile(adJoinNative(p.path,adLocalManifestName))
	if err!=nil{return nil,err}
	p.writer,err=newADPackageWriter(p.data,identity,recipientDER,pin,limit)
	if err!=nil{return nil,err}
	return p,nil
}

// Hold an ordinary, single-link file against write/delete during readback.
// Use the same handle for hashing and metadata checks. No reparse following.
func readADLocalFile(path string,dir syscall.Handle,limit uint64)(f *os.File,info syscall.ByHandleFileInformation,err error){
	p,err:=syscall.UTF16PtrFromString(path)
	if err!=nil{return nil,info,err}
	handle,err:=syscall.CreateFile(p,syscall.GENERIC_READ,syscall.FILE_SHARE_READ,nil,syscall.OPEN_EXISTING,0x00200000,0)
	if err!=nil{return nil,info,err}
	defer func(){if err!=nil{err=errors.Join(err,syscall.CloseHandle(handle))}}()
	if err=syscall.GetFileInformationByHandle(handle,&info);err!=nil{return nil,info,err}
	size:=uint64(info.FileSizeHigh)<<32|uint64(info.FileSizeLow)
	if info.FileAttributes&(syscall.FILE_ATTRIBUTE_DIRECTORY|syscall.FILE_ATTRIBUTE_REPARSE_POINT)!=0||info.NumberOfLinks!=1||size==0||size>limit{
		return nil,info,fmt.Errorf("invalid local recovery file")
	}
	if err=adLocalSameVolume(dir,handle);err!=nil{return nil,info,err}
	return os.NewFile(uintptr(handle),path),info,nil
}

func adLocalReadback(f *os.File,before syscall.ByHandleFileInformation,max uint64)(string,uint64,error){
	e:=newADByteEvidence()
	if _,err:=io.CopyBuffer(e,io.LimitReader(f,int64(max)+1),make([]byte,1<<20));err!=nil{return "",0,err}
	size:=uint64(before.FileSizeHigh)<<32|uint64(before.FileSizeLow)
	var after syscall.ByHandleFileInformation
	if err:=syscall.GetFileInformationByHandle(syscall.Handle(f.Fd()),&after);err!=nil{return "",0,err}
	if e.n!=size||e.n>max||!stableIntegrityIdentity(before,after){return "",0,fmt.Errorf("local recovery file changed during readback")}
	return e.digest(),e.n,nil
}

func writeADLocalSmall(path string,b []byte)error{
	if len(b)==0||len(b)>maxPolicyBytes{return fmt.Errorf("invalid local receipt or commit size")}
	f,err:=createADLocalFile(path)
	if err!=nil{return err}
	if err:=adEnvelopeWrite(f,b);err!=nil{return errors.Join(err,f.Close())}
	return flushADLocalFile(f)
}

func checkADLocalNames(path string,want ...string)error{
	entries,err:=os.ReadDir(path)
	if err!=nil{return err}
	if len(entries)!=len(want){return fmt.Errorf("unexpected local recovery directory membership")}
	allowed:=map[string]bool{}
	for _,n:=range want{allowed[n]=true}
	for _,e:=range entries{
		if !allowed[e.Name()]||e.IsDir()||e.Type()&os.ModeSymlink!=0{return fmt.Errorf("unexpected local recovery directory entry")}
	}
	return nil
}

// finish writes and flushes four package files, verifies their exact bytes
// via held native read handles, and writes the final create-only marker.
// The marker records candidate publication, NOT volume durability or
// independent recipient-key verification. No BackupComplete may rely on
// this evidence until stronger persistence and coverage gates are met.
func (p *adLocalPackage)finish(signer ed25519.PrivateKey,producerPin,jobPin,approvalPin,signatureID string,now time.Time)(out adLocalPublicationEvidence,err error){
	if p==nil||p.failed||p.committed||p.writer==nil||p.data==nil||p.manifest==nil{return out,fmt.Errorf("local recovery package not writable")}
	defer func(){if err!=nil{p.failed=true;p.writer.abort();out.State="local_publication_incomplete_or_held"}}()
	receipt,sig,err:=p.writer.finish(p.manifest,signer,producerPin,jobPin,approvalPin,signatureID,now)
	if err!=nil{return out,err}
	dataErr:=flushADLocalFile(p.data)
	p.data=nil
	manifestErr:=flushADLocalFile(p.manifest)
	p.manifest=nil
	if err:=errors.Join(dataErr,manifestErr);err!=nil{return out,err}
	if err:=writeADLocalSmall(adJoinNative(p.path,adLocalReceiptName),receipt);err!=nil{return out,err}
	if err:=writeADLocalSmall(adJoinNative(p.path,adLocalSignatureName),sig);err!=nil{return out,err}
	r,err:=verifyADPackageReceipt(receipt,sig,signer.Public().(ed25519.PublicKey),producerPin,digest(receipt),now)
	if err!=nil{return out,err}
	if r.OperationID!=p.operation{return out,fmt.Errorf("local receipt operation mismatch")}
	if err:=checkADLocalNames(p.path,adLocalDataName,adLocalManifestName,adLocalReceiptName,adLocalSignatureName);err!=nil{return out,err}
	var held []*os.File
	defer func(){for _,f:=range held{err=errors.Join(err,f.Close())}}()
	for _,want:=range []struct{name,sha string; size uint64}{
		{adLocalDataName,r.DataCipherSHA256,r.DataCipherBytes},
		{adLocalManifestName,r.ManifestCipherSHA256,r.ManifestCipherBytes},
		{adLocalReceiptName,digest(receipt),uint64(len(receipt))},
		{adLocalSignatureName,digest(sig),uint64(len(sig))},
	}{
		f,info,err:=readADLocalFile(adJoinNative(p.path,want.name),p.dirHandle,want.size)
		if err!=nil{return out,err}
		held=append(held,f)
		d,n,err:=adLocalReadback(f,info,want.size)
		if err!=nil{return out,err}
		if d!=want.sha||n!=want.size{return out,fmt.Errorf("local recovery ciphertext or receipt readback mismatch")}
	}
	c:=adLocalCommit{"guidon.local_ad_commit.v1",p.operation,digest(receipt),digest(sig),"candidate_files_flushed_volume_durability_unverified"}
	b,err:=json.Marshal(c)
	if err!=nil{return out,err}
	if err:=writeADLocalSmall(adJoinNative(p.path,adLocalCommitName),b);err!=nil{return out,err}
	f,info,err:=readADLocalFile(adJoinNative(p.path,adLocalCommitName),p.dirHandle,uint64(len(b)))
	if err!=nil{return out,err}
	defer func(){err=errors.Join(err,f.Close())}()
	d,n,err:=adLocalReadback(f,info,uint64(len(b)))
	if err!=nil||n!=uint64(len(b))||d!=digest(b){return out,fmt.Errorf("local recovery commit readback failed: %v",err)}
	if err:=checkADLocalNames(p.path,adLocalDataName,adLocalManifestName,adLocalReceiptName,adLocalSignatureName,adLocalCommitName);err!=nil{return out,err}
	p.committed=true
	return adLocalPublicationEvidence{p.operation,c.ReceiptSHA256,d,c.State},nil
}

func decodeADLocalCommit(b []byte,operation,receiptDigest,signatureDigest string)(adLocalCommit,error){
	var c adLocalCommit
	if err:=flatJSON(b,&c,"schema","operation_id","receipt_sha256","signature_sha256","state");err!=nil{return c,err}
	if c.Schema!="guidon.local_ad_commit.v1"||!nonzeroUUID(c.OperationID,true)||c.OperationID!=operation||
		!validDigest(receiptDigest)||!validDigest(signatureDigest)||c.ReceiptSHA256!=receiptDigest||c.SignatureSHA256!=signatureDigest||
		c.State!="candidate_files_flushed_volume_durability_unverified"{
		return c,fmt.Errorf("invalid local recovery commit binding")
	}
	canonical,err:=json.Marshal(c)
	if err!=nil||!bytes.Equal(canonical,b){return c,fmt.Errorf("noncanonical local recovery commit")}
	return c,nil
}

// close never deletes, repairs, or resumes a partial package. It only
// releases owned handles. A committed candidate remains a candidate.
func (p *adLocalPackage)close()error{
	if p==nil{return nil}
	var err error
	if p.writer!=nil&&!p.committed{p.writer.abort()}
	for _,f:=range []*os.File{p.data,p.manifest}{if f!=nil{err=errors.Join(err,f.Close())}}
	p.data=nil;p.manifest=nil
	for _,h:=range []syscall.Handle{p.dirHandle,p.rootHandle}{if h!=0{err=errors.Join(err,syscall.CloseHandle(h))}}
	p.dirHandle=0;p.rootHandle=0
	return err
}
