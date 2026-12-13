// Copyright (c) 2026 John Joseph Wood. All rights reserved.
// Use of this source code is governed by the Guidon
// Source Review License, Version 1.0, found in the repository root LICENSE file.

package ad

import (
	"errors"
	"reflect"
	"testing"
)

func TestADCopyCoordinatorSequence(t *testing.T){
	for _,fail:=range []string{"","review","journal","capture","coverage","persist","complete"}{
		t.Run(fail,func(t *testing.T){
			var calls []string
			step:=func(s string)error{
				calls=append(calls,s)
				if s==fail&&fail!=""{return errors.New("injected failure")}
				return nil
			}
			v:=`\\?\Volume{11111111-1111-4111-8111-111111111111}\`
			id:=ADCopySnapshot{VolumeGUID:v,SetID:"22222222-2222-4222-8222-222222222222",SnapshotID:"33333333-3333-4333-8333-333333333333"}
			m:=id;m.Device=`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7`
			o:=adCopySessionOps{
				selectComponents:func()error{return step("select")},
				define:func([]string)([]ADCopySnapshot,error){return []ADCopySnapshot{id},step("define")},
				prepare:func()error{return step("prepare")},
				snapshot:func()error{return step("snapshot")},
				mappings:func()([]ADCopySnapshot,error){return []ADCopySnapshot{m},step("map")},
				documents:func()([]ADCopyDocument,error){return nil,step("docs")},
				markSuccessful:func()error{return step("mark")},
				requesterDocument:func()([]byte,error){return []byte("xml"),step("xml")},
				complete:func(p func()error)error{if err:=p();err!=nil{return err};return step("complete")},
				close:func()error{return step("close")},
			}
			h:=ADCopySessionHooks{
				ReviewAndReserve:func(VSSInventory)([]string,error){return []string{v},step("review")},
				Journal:func([]ADCopySnapshot)error{return step("journal")},
				Capture:func([]ADCopySnapshot,[]ADCopyDocument)error{return step("capture")},
				ConfirmCoverage:func()error{return step("coverage")},
				Persist:func([]byte)error{return step("persist")},
			}
			out,err:=runADCopySession(o,h)
			want:=[]string{"review","select","define","journal","prepare","snapshot","map","docs","capture","coverage","mark","xml","persist","complete"}
			if fail!=""{
				if err==nil{t.Fatal("failed stage accepted")}
				for i,s:=range want{if s==fail{want=want[:i+1];break}}
			}else if err!=nil||out.Stage!="backup_complete_writer_status_observed"{t.Fatalf("coordinator %+v %v",out,err)}
			want=append(want,"close")
			if !reflect.DeepEqual(calls,want){t.Fatalf("got %v want %v",calls,want)}
		})
	}
}

func TestADCopyCandidateNeverCompletes(t *testing.T){
	v:=`\\?\Volume{11111111-1111-4111-8111-111111111111}\`
	id:=ADCopySnapshot{VolumeGUID:v,SetID:"22222222-2222-4222-8222-222222222222",SnapshotID:"33333333-3333-4333-8333-333333333333"}
	m:=id;m.Device=`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy7`
	noop:=func()error{return nil}
	closed:=false
	o:=adCopySessionOps{
		selectComponents:noop,define:func([]string)([]ADCopySnapshot,error){return []ADCopySnapshot{id},nil},
		prepare:noop,snapshot:noop,mappings:func()([]ADCopySnapshot,error){return []ADCopySnapshot{m},nil},
		documents:func()([]ADCopyDocument,error){return nil,nil},
		markSuccessful:func()error{t.Fatal("candidate marked successful");return nil},
		complete:func(func()error)error{t.Fatal("candidate sent BackupComplete");return nil},
		candidateDocument:func()([]byte,error){return []byte("candidate"),nil},
		close:func()error{closed=true;return nil},
	}
	h:=ADCopyCandidateHooks{
		ReviewAndReserve:func(VSSInventory)([]string,error){return []string{v},nil},
		Journal:func([]ADCopySnapshot)error{return nil},
		Capture:func([]ADCopySnapshot,[]ADCopyDocument)error{return nil},
		PersistCandidate:func(b []byte)error{if string(b)!="candidate"{t.Fatal("wrong XML")};return nil},
	}
	out,err:=runADCopyCandidateSession(o,h)
	if err!=nil||!closed||out.Stage!="candidate_package_persisted_backup_complete_not_dispatched"{t.Fatalf("candidate %+v %v",out,err)}
	closed=false
	h.PersistCandidate=func([]byte)error{return errors.New("injected failure")}
	if out,err:=runADCopyCandidateSession(o,h);err==nil||!closed||out.Stage=="candidate_package_persisted_backup_complete_not_dispatched"{t.Fatal("candidate persistence failure hidden")}
}
