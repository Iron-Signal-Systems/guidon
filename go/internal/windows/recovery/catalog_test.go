// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"encoding/json"
	"testing"
	"time"
)

func TestCatalogCoverageBinding(t *testing.T) {
	now:=time.Date(2026,12,9,12,0,10,0,time.UTC)
	a:=`\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\`
	d:=`\\?\Volume{11234567-89ab-cdef-0123-456789abcdef}\`
	r:=reservationRecord{OperationID:"019b0000-0000-7000-8000-000000000001",DestinationGUID:d,PlanSHA256:digest([]byte("plan"))}
	p:=nativeCaptureResult{StartedUTC:now,FinishedUTC:now.Add(time.Minute),ProcessID:42,ExitCode:0,State:string(stageExitZero)}
	s:=CatalogSet{VersionID:"12/09/2026-12:00",BackupSetID:"12345678-1234-1234-1234-123456789abc",SnapshotID:"22345678-1234-1234-1234-123456789abc",BackupUTC:now.Truncate(time.Minute),RecoveryTypes:[]string{"Volumes","SystemState","BareMetalRecovery"},VSSOption:"VssCopyBackup",Volumes:[]string{a}}
	raw,_:=json.Marshal([]CatalogSet{s})
	sets,err:=decodeCatalog(raw)
	if err!=nil {t.Fatal(err)}
	o:=CatalogObservation{DestinationGUID:d,Sets:sets,ObservedUTC:p.FinishedUTC}
	required:=[]RequiredVolume{{VolumeGUID:a,ADSource:true}}
	e,err:=verifyCatalog(r,required,p,o)
	if err!=nil || e.State!="catalog_scope_matches_integrity_unverified" {t.Fatalf("%+v %v",e,err)}
	o.Sets=append(o.Sets,s)
	if _,err:=verifyCatalog(r,required,p,o);err==nil {t.Fatal("accepted ambiguous version")}
	o.Sets=o.Sets[:1]
	o.Sets[0].BackupUTC=now.Add(-time.Hour)
	if _,err:=verifyCatalog(r,required,p,o);err==nil {t.Fatal("accepted stale backup")}
	o.Sets[0]=s
	o.Sets[0].RecoveryTypes=[]string{"Volumes"}
	if _,err:=verifyCatalog(r,required,p,o);err==nil {t.Fatal("accepted missing system state")}
	o.Sets[0]=s
	o.Sets[0].Volumes=[]string{d}
	if _,err:=verifyCatalog(r,required,p,o);err==nil {t.Fatal("accepted wrong volume")}
}
