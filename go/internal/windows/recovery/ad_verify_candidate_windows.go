// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
 "crypto/ed25519"
 "crypto/x509"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
 "syscall"
 "time"

 "github.com/Iron-Signal-Systems/guidon/go/internal/windows/ad"
)

// ADCandidateVerificationRequest contains independently obtained identities.
// The private key is opened only on the verification host. No plaintext
// objects or manifest are written to disk, and no restore is attempted.
type ADCandidateVerificationRequest struct {
 Directory, OperationID, ReceiptSHA256, CommitSHA256 string
 JobSHA256, ApprovalSHA256, ProfileSHA256, ScopeSHA256, SnapshotSetID string
 ProducerPublicPath, ProducerPin, RecipientPrivatePath, RecipientPin string
 ReviewCoverage bool
 RestorePreflight bool
 ReviewWriterContracts bool
 ReviewRequester bool
 ShowNTDSMetadataSample bool
}

type ADCandidateVerificationResult struct {
 OperationID string
 ReceiptSHA256 string
 CommitSHA256 string
 EntryCount int
 PlaintextBytes uint64
 State string
 Coverage *ADCandidateCoverageReview `json:",omitempty"`
 RestorePlan *ADRestorePreflight `json:",omitempty"`
 WriterReview *ADWriterRestoreReview `json:",omitempty"`
 RequesterReview *ADRequesterReview `json:",omitempty"`
}

// Read only a bounded regular key file. The caller must use independent
// protected custody; this is not a key provisioning or ACL repair API.
func readADVerificationKey(path string,limit int64)([]byte,error){
 f,err:=os.Open(path)
 if err!=nil{return nil,err}
 defer f.Close()
 info,err:=f.Stat()
 if err!=nil{return nil,err}
 if !info.Mode().IsRegular()||info.Size()<=0||info.Size()>limit{return nil,fmt.Errorf("invalid verification key file")}
 b,err:=io.ReadAll(io.LimitReader(f,limit+1))
 if err!=nil{return nil,err}
 if int64(len(b))!=info.Size(){clear(b);return nil,fmt.Errorf("verification key size changed")}
 return b,nil
}

// Verify all five exact package members, signature, commit marker, signed
// operation binding, authenticated encryption frames and every manifest
// range. Use existing native held-file read primitives to prevent writes
// or deletion of members during inspection. This is byte integrity only.
func VerifyADCandidatePackage(q ADCandidateVerificationRequest,now time.Time)(out ADCandidateVerificationResult,err error){
 if q.ShowNTDSMetadataSample&&!q.ReviewRequester{return out,fmt.Errorf("NTDS metadata diagnostic requires requester review")}
 if !filepath.IsAbs(q.Directory)||filepath.Base(q.Directory)!="Guidon-AD-"+q.OperationID||
 !nonzeroUUID(q.OperationID,true)||!validDigest(q.CommitSHA256)||!validDigest(q.ReceiptSHA256)||
 !validDigest(q.ProducerPin)||!validDigest(q.RecipientPin)||q.ProducerPin==q.RecipientPin{
  return out,fmt.Errorf("independent AD verification identities required")
 }
 identity:=adRecoveryManifest{Schema:adManifestSchema,OperationID:q.OperationID,
 JobSHA256:q.JobSHA256,ApprovalSHA256:q.ApprovalSHA256,ProfileSHA256:q.ProfileSHA256,
 ScopeSHA256:q.ScopeSHA256,SnapshotSetID:q.SnapshotSetID}
 binding,err:=adPackageBinding(identity,q.RecipientPin)
 if err!=nil{return out,err}
 pub,err:=readADVerificationKey(q.ProducerPublicPath,ed25519.PublicKeySize)
 if err!=nil||len(pub)!=ed25519.PublicKeySize||digest(pub)!=q.ProducerPin{return out,fmt.Errorf("producer public key pin mismatch")}
 privateDER,err:=readADVerificationKey(q.RecipientPrivatePath,16384)
 if err!=nil{return out,err}
 defer clear(privateDER)
 private,err:=x509.ParsePKCS1PrivateKey(privateDER)
 if err!=nil{return out,fmt.Errorf("invalid recipient private key")}
 der,err:=x509.MarshalPKIXPublicKey(&private.PublicKey)
 if err!=nil{return out,err}
 if _,err:=adEnvelopeRecipient(der,q.RecipientPin);err!=nil{return out,err}
 h,err:=openADLocalDirectory(q.Directory)
 if err!=nil{return out,err}
 defer func(){err=errors.Join(err,syscall.CloseHandle(h));if err!=nil{out.State="package_verification_failed";out.Coverage=nil;out.RestorePlan=nil;out.WriterReview=nil;out.RequesterReview=nil}}()
 names:=[]string{adLocalDataName,adLocalManifestName,adLocalReceiptName,adLocalSignatureName,adLocalCommitName}
 if err:=checkADLocalNames(q.Directory,names...);err!=nil{return out,err}
 var held []adLocalHeldFile
 defer func(){for _,f:=range held{err=errors.Join(err,f.file.Close())}}()
 open:=func(name string,limit uint64)(adLocalHeldFile,error){
  f,info,err:=readADLocalFile(filepath.Join(q.Directory,name),h,limit)
  if err!=nil{return adLocalHeldFile{},err}
  x:=adLocalHeldFile{f,info};held=append(held,x);return x,nil
 }
 small:=func(name string)([]byte,error){
  f,err:=open(name,maxPolicyBytes);if err!=nil{return nil,err}
  b,err:=io.ReadAll(io.LimitReader(f.file,maxPolicyBytes+1))
  if err!=nil{return nil,err}
  if uint64(len(b))!=(uint64(f.info.FileSizeHigh)<<32|uint64(f.info.FileSizeLow)){return nil,fmt.Errorf("verification member size changed")}
  return b,nil
 }
 receipt,err:=small(adLocalReceiptName);if err!=nil{return out,err}
 sig,err:=small(adLocalSignatureName);if err!=nil{return out,err}
 commit,err:=small(adLocalCommitName);if err!=nil{return out,err}
 if digest(commit)!=q.CommitSHA256{return out,fmt.Errorf("independent commit digest mismatch")}
 if _,err:=decodeADLocalCommit(commit,q.OperationID,q.ReceiptSHA256,digest(sig));err!=nil{return out,err}
 r,err:=verifyADPackageReceipt(receipt,sig,ed25519.PublicKey(pub),q.ProducerPin,q.ReceiptSHA256,now)
 if err!=nil{return out,err}
 if r.OperationID!=q.OperationID||r.BindingSHA256!=binding||r.RecipientPin!=q.RecipientPin{return out,fmt.Errorf("independent capture binding mismatch")}
 data,err:=open(adLocalDataName,r.DataCipherBytes);if err!=nil{return out,err}
 manifest,err:=open(adLocalManifestName,r.ManifestCipherBytes);if err!=nil{return out,err}
 var coverage *ADCandidateCoverageReview
 var preflight *ADRestorePreflight
 var writerReview *ADWriterRestoreReview
 var requesterReview *ADRequesterReview
 var metadata adCoverageMetadata
 var streams adRestoreStreamReview
 defer metadata.clear()
 defer streams.abort()
 var v adPackageVerification
 if q.RestorePreflight||q.ReviewWriterContracts||q.ReviewRequester{
  // Retain the same immutable native read handles for full verification
  // and subsequent exact junction range reads. No second full data pass.
  session,err:=openADVerifiedRestoreRanges(data.file,manifest.file,int64(r.DataCipherBytes),int64(r.ManifestCipherBytes),receipt,sig,ed25519.PublicKey(pub),q.ProducerPin,q.ReceiptSHA256,private,now,func(e adManifestEntry,p []byte)error{
   if err:=metadata.consume(e,p);err!=nil{return err}
   if q.RestorePreflight{return streams.consume(e,p)}
   return nil
  })
  if err!=nil{return out,err}
  defer session.close()
  m:=session.manifest
  review,err:=metadata.review(m)
  if err!=nil{return out,err}
  coverage=&review
  if q.RestorePreflight{
   plan,err:=buildADRestorePreflight(m,&metadata,&streams,session.open)
   if err!=nil{return out,err}
   preflight=&plan
  }
  if q.ReviewWriterContracts{
   review,err:=reviewADSavedWriterContracts(m,&metadata,session.open,ad.ExamineStoredVSSWriter)
   if err!=nil{return out,err}
   writerReview=&review
  }
  if q.ReviewRequester{
   examine:=ad.ExamineStoredVSSRequester
   if q.ShowNTDSMetadataSample{examine=ad.ExamineStoredVSSRequesterExpirationSample}
   review,err:=reviewADSavedRequester(m,&metadata,session.open,examine)
   if err!=nil{return out,err}
   if !review.SelectionMatches{
    for i:=range review.Components{review.Components[i].NTDSMetadataSample=""}
   }
   requesterReview=&review
  }
  v=adPackageVerification{m.OperationID,q.ReceiptSHA256,len(m.Entries),m.DataBytes,"package_bytes_verified_coverage_unverified"}
 }else{
  var observe func(adManifestEntry,[]byte)error
  var finish func(adRecoveryManifest)error
  if q.ReviewCoverage{
   observe=metadata.consume
   finish=func(m adRecoveryManifest)error{
    review,err:=metadata.review(m)
    if err!=nil{return err}
    coverage=&review
    return nil
   }
  }
  v,err=verifyADPackageWithMetadata(data.file,manifest.file,receipt,sig,ed25519.PublicKey(pub),q.ProducerPin,q.ReceiptSHA256,private,now,observe,finish)
  if err!=nil{return out,err}
 }
 for _,f:=range held{
  var after syscall.ByHandleFileInformation
  if err:=syscall.GetFileInformationByHandle(syscall.Handle(f.file.Fd()),&after);err!=nil{return out,err}
  if !stableIntegrityIdentity(f.info,after){return out,fmt.Errorf("held verification member changed")}
 }
 if err:=checkADLocalNames(q.Directory,names...);err!=nil{return out,err}
 return ADCandidateVerificationResult{v.OperationID,v.ReceiptSHA256,q.CommitSHA256,v.EntryCount,v.PlaintextBytes,v.State,coverage,preflight,writerReview,requesterReview},nil
}
