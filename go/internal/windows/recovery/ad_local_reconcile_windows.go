// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"
)

type adLocalReconciliation struct {
	OperationID string
	ReceiptSHA256 string
	CommitSHA256 string
	State string
	VolumeFlushState string
}

type adLocalHeldFile struct{
	file *os.File
	info syscall.ByHandleFileInformation
}

// Read-only candidate reconciliation. Exact independent expectations
// are mandatory, including the marker digest. No missing marker or file
// may be repaired. No private recipient key is needed on this host.
// This establishes ciphertext integrity, not AD coverage or restore eligibility.
func reconcileADLocalCandidateAt(root,operation,expectedReceipt,expectedCommit string,producer ed25519.PublicKey,pin string,now time.Time)(adLocalReconciliation,error){
	return inspectADLocalCandidateAt(root,operation,expectedReceipt,expectedCommit,producer,pin,now,nil)
}

// The optional barrier is an internal test/native durability boundary,
// executed only while all exact member handles are held against writes
// and deletion. The caller must independently serialize storage ownership.
func inspectADLocalCandidateAt(root,operation,expectedReceipt,expectedCommit string,producer ed25519.PublicKey,pin string,now time.Time,barrier func()error)(out adLocalReconciliation,err error){
	out=adLocalReconciliation{OperationID:operation,State:"local_candidate_held",VolumeFlushState:"not_performed"}
	defer func(){if err!=nil{out.State="local_candidate_held"}}()
	if !nonzeroUUID(operation,true)||!validDigest(expectedReceipt)||!validDigest(expectedCommit)||
		len(producer)!=ed25519.PublicKeySize||!validDigest(pin)||digest(producer)!=pin{
		return out,fmt.Errorf("independent local candidate identity required")
	}
	rh,err:=openADLocalDirectory(root)
	if err!=nil{return out,err}
	defer func(){err=errors.Join(err,syscall.CloseHandle(rh))}()
	path:=adJoinNative(root,"Guidon-AD-"+operation)
	dh,err:=openADLocalDirectory(path)
	if err!=nil{return out,err}
	defer func(){err=errors.Join(err,syscall.CloseHandle(dh))}()
	if err:=adLocalSameVolume(rh,dh);err!=nil{return out,err}
	names:=[]string{adLocalDataName,adLocalManifestName,adLocalReceiptName,adLocalSignatureName,adLocalCommitName}
	if err:=checkADLocalNames(path,names...);err!=nil{return out,err}
	var held []adLocalHeldFile
	defer func(){for _,f:=range held{err=errors.Join(err,f.file.Close())}}()
	open:=func(name string,limit uint64)(adLocalHeldFile,error){
		f,info,err:=readADLocalFile(adJoinNative(path,name),dh,limit)
		if err!=nil{return adLocalHeldFile{},err}
		entry:=adLocalHeldFile{f,info}
		held=append(held,entry)
		return entry,nil
	}
	small:=func(name string)([]byte,error){
		f,err:=open(name,maxPolicyBytes)
		if err!=nil{return nil,err}
		b,err:=io.ReadAll(io.LimitReader(f.file,maxPolicyBytes+1))
		if err!=nil{return nil,err}
		size:=uint64(f.info.FileSizeHigh)<<32|uint64(f.info.FileSizeLow)
		if len(b)==0||len(b)>maxPolicyBytes||uint64(len(b))!=size{return nil,fmt.Errorf("local receipt/commit size mismatch")}
		return b,nil
	}
	receipt,err:=small(adLocalReceiptName)
	if err!=nil{return out,err}
	signature,err:=small(adLocalSignatureName)
	if err!=nil{return out,err}
	commit,err:=small(adLocalCommitName)
	if err!=nil{return out,err}
	if digest(commit)!=expectedCommit{return out,fmt.Errorf("local commit differs from independent expected digest")}
	r,err:=verifyADPackageReceipt(receipt,signature,producer,pin,expectedReceipt,now)
	if err!=nil{return out,err}
	if r.OperationID!=operation{return out,fmt.Errorf("local receipt operation mismatch")}
	if _,err:=decodeADLocalCommit(commit,operation,expectedReceipt,digest(signature));err!=nil{return out,err}
	for _,want:=range []struct{name,sha string;size uint64}{
		{adLocalDataName,r.DataCipherSHA256,r.DataCipherBytes},
		{adLocalManifestName,r.ManifestCipherSHA256,r.ManifestCipherBytes},
	}{
		f,err:=open(want.name,want.size)
		if err!=nil{return out,err}
		d,n,err:=adLocalReadback(f.file,f.info,want.size)
		if err!=nil{return out,err}
		if d!=want.sha||n!=want.size{return out,fmt.Errorf("local candidate ciphertext mismatch")}
	}
	checkHeld:=func()error{
		for _,f:=range held{
			var after syscall.ByHandleFileInformation
			if err:=syscall.GetFileInformationByHandle(syscall.Handle(f.file.Fd()),&after);err!=nil{return err}
			if !stableIntegrityIdentity(f.info,after){return fmt.Errorf("held local candidate changed")}
		}
		return checkADLocalNames(path,names...)
	}
	if err:=checkHeld();err!=nil{return out,err}
	if barrier!=nil{
		out.VolumeFlushState="attempted_not_established"
		if err:=barrier();err!=nil{return out,err}
		if err:=checkHeld();err!=nil{return out,err}
		out.VolumeFlushState="barrier_completed_hardware_persistence_unverified"
	}
	out.ReceiptSHA256=expectedReceipt
	out.CommitSHA256=expectedCommit
	out.State="candidate_ciphertext_reconciled_coverage_unverified"
	return out,nil
}

// Verify actual volume and GPT disk against the already authorized job.
// Do not use remaining capacity as a substitute for disk identity after
// capture, and do not rely on an unstable drive letter for the write.
func adLocalDestinationIdentity(job ADCaptureJob)(string,uint32,error){
	root,err:=driveRoot(job.DestinationDrive)
	if err!=nil||root[:2]!=job.DestinationDrive{return "",0,fmt.Errorf("invalid authorized drive")}
	if !nonzeroUUID(job.DestinationDiskID,false){return "",0,fmt.Errorf("invalid authorized disk")}
	t,err:=inspectVolume(root)
	if err!=nil{return "",0,err}
	g,err:=guidRoot(t.VolumeGUID)
	if err!=nil||g!=job.DestinationVolumeGUID{return "",0,fmt.Errorf("authorized volume changed")}
	layout,err:=inspectDiskLayout(t.DiskNumber)
	if err!=nil{return "",0,err}
	if layout.DiskID!=job.DestinationDiskID{return "",0,fmt.Errorf("authorized disk changed")}
	return g,t.DiskNumber,nil
}

// Native volume flush requires administrative access (Microsoft
// FlushFileBuffers documentation). Never elevate the backup worker or
// acquire broader privileges here. No raw writes, lock, dismount, or
// filesystem repair. The future narrowly authorized privileged boundary
// must retain shared ownership and complete source/destination exclusion.
// https://learn.microsoft.com/windows/win32/api/fileapi/nf-fileapi-flushfilebuffers
func flushADLocalVolume(job ADCaptureJob)(err error){
	g,disk,err:=adLocalDestinationIdentity(job)
	if err!=nil{return err}
	p,err:=syscall.UTF16PtrFromString(strings.TrimSuffix(g,`\`))
	if err!=nil{return err}
	handle,err:=syscall.CreateFile(p,syscall.GENERIC_WRITE,syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,nil,syscall.OPEN_EXISTING,0,0)
	if err!=nil{return fmt.Errorf("open authorized recovery volume for flush: %w",err)}
	defer func(){err=errors.Join(err,syscall.CloseHandle(handle))}()
	// Confirm the actual opened volume extent before flushing.
	var buf [32]byte
	var n uint32
	if err:=syscall.DeviceIoControl(handle,ioctlVolumeDiskExtents,nil,0,&buf[0],uint32(len(buf)),&n,nil);err!=nil{return err}
	actual,err:=decodeExtent(buf[:],n)
	if err!=nil||actual!=disk{return fmt.Errorf("opened recovery volume extent mismatch")}
	layout,err:=inspectDiskLayout(actual)
	if err!=nil{return err}
	if layout.DiskID!=job.DestinationDiskID{return fmt.Errorf("opened recovery disk identity mismatch")}
	if err:=syscall.FlushFileBuffers(handle);err!=nil{return fmt.Errorf("flush authorized recovery volume: %w",err)}
	after,afterDisk,err:=adLocalDestinationIdentity(job)
	if err!=nil||after!=g||afterDisk!=disk{return fmt.Errorf("recovery destination changed during flush")}
	return nil
}

// No executable currently invokes these functions. Read-only reconciliation
// and privileged flushing remain distinct so a recovery verifier does not
// need administrative volume access just to inspect a package.
func reconcileADLocalCandidate(job ADCaptureJob,receipt,commit string,producer ed25519.PublicKey,pin string,now time.Time)(adLocalReconciliation,error){
	root,_,err:=adLocalDestinationIdentity(job)
	if err!=nil{return adLocalReconciliation{},err}
	return reconcileADLocalCandidateAt(root,job.OperationID,receipt,commit,producer,pin,now)
}

func flushReconciledADLocalCandidate(job ADCaptureJob,receipt,commit string,producer ed25519.PublicKey,pin string,now time.Time)(adLocalReconciliation,error){
	root,_,err:=adLocalDestinationIdentity(job)
	if err!=nil{return adLocalReconciliation{},err}
	return inspectADLocalCandidateAt(root,job.OperationID,receipt,commit,producer,pin,now,func()error{return flushADLocalVolume(job)})
}
