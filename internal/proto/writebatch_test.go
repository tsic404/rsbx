package proto

import (
	"bytes"
	"testing"
)

func TestCapPayload__RoundTrips(t *testing.T) {
	p := CapPayload(CapWriteBatch)
	caps, err := DecodeCap(p)
	if err != nil || caps&CapWriteBatch == 0 {
		t.Fatalf("caps=%d err=%v", caps, err)
	}
	if _, err := DecodeCap(p[:3]); err == nil {
		t.Fatal("short capability payload accepted")
	}
}

func TestBatchReqResp__RoundTripAndRejectMalformed(t *testing.T) {
	req := &BatchReq{ID: 9, Items: []*FxReq{
		{ID: 1, Op: FxPwrite, Handle: 4, Offset: 8, Data: []byte("abcd")},
		{ID: 2, Op: FxPwrite, Handle: 5, Offset: 0, Data: []byte("xy")},
	}}
	got, err := DecodeBatchReq(req.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != 9 || len(got.Items) != 2 || got.Items[0].ID != 1 || !bytes.Equal(got.Items[0].Data, []byte("abcd")) || got.Items[1].Handle != 5 {
		t.Fatalf("decoded req = %+v", got)
	}
	// Trailing bytes and an oversized item count are rejected.
	if _, err := DecodeBatchReq(append(req.Encode(), 0)); err == nil {
		t.Fatal("trailing bytes accepted")
	}
	bad := (&BatchReq{ID: 1}).Encode()
	bad[7] = 33
	if _, err := DecodeBatchReq(bad); err == nil {
		t.Fatal("oversized item count accepted")
	}

	resp := &BatchResp{ID: 9, Items: []*FxResp{
		{ID: 1, Kind: KOk, Count: 4},
		{ID: 2, Kind: KErr, Err: "no space", Errno: 28},
	}}
	gotResp, err := DecodeBatchResp(resp.Encode())
	if err != nil {
		t.Fatal(err)
	}
	if gotResp.ID != 9 || len(gotResp.Items) != 2 || gotResp.Items[0].Count != 4 || gotResp.Items[1].Errno != 28 {
		t.Fatalf("decoded resp = %+v", gotResp)
	}
	if _, err := DecodeBatchResp(append(resp.Encode(), 0)); err == nil {
		t.Fatal("trailing response bytes accepted")
	}
}
