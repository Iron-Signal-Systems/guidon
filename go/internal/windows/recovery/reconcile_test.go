// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package recovery

import (
	"encoding/json"
	"testing"
	"time"
)

func TestReconcilePrefix(t *testing.T) {
	now:=time.Now().UTC()
	r:=reservationRecord{OperationID:"019b0000-0000-7000-8000-000000000001",CreatedUTC:now}
	m:=map[captureStage]stageRecord{}
	add:=func(s captureStage,pid int,code *int) {m[s]=stageRecord{r.OperationID,s,now,pid,code}}
	add(stageReserved,0,nil)
	add(stageIntent,0,nil)
	if last,err:=reconcileStages(r,m);err!=nil || last!=stageIntent {t.Fatalf("%s %v",last,err)}
	zero:=0
	add(stageExitZero,42,&zero)
	if _,err:=reconcileStages(r,m);err==nil {t.Fatal("accepted skipped start")}
	add(stageStarted,42,nil)
	if last,err:=reconcileStages(r,m);err!=nil || last!=stageExitZero {t.Fatalf("%s %v",last,err)}
	add(stageStartFailed,0,nil)
	if _,err:=reconcileStages(r,m);err==nil {t.Fatal("accepted conflicting terminal")}
	delete(m,stageStartFailed)
	add(stageExitZero,43,&zero)
	if _,err:=reconcileStages(r,m);err==nil {t.Fatal("accepted changed PID")}
}

func TestReservationDecoding(t *testing.T) {
	r:=reservationRecord{"019b0000-0000-7000-8000-000000000001",digest([]byte("policy")),digest([]byte("plan")),`\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\`,"12345678-1234-1234-1234-123456789abc",time.Now().UTC()}
	b,_:=json.Marshal(r)
	if _,err:=decodeReservation(b);err!=nil {t.Fatal(err)}
	if _,err:=decodeReservation(append([]byte(" "),b...));err==nil {t.Fatal("accepted changed encoding")}
	if _,err:=decodeReservation(append([]byte(`{"operation_id":"duplicate",`),b[1:]...));err==nil {t.Fatal("accepted duplicate")}
}
