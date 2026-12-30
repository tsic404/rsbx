package proto

import "testing"

func TestWatchPayload__RoundTripsTargets(t *testing.T) {
	targets := []string{"/root/skills", "/tasks/*/home/skills"}
	got, err := DecodeWatch(WatchPayload(targets))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(targets) || got[0] != targets[0] || got[1] != targets[1] {
		t.Fatalf("targets = %v, want %v", got, targets)
	}
	empty, err := DecodeWatch(WatchPayload(nil))
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty payload = %v, %v", empty, err)
	}
}

func TestWatchEventPayload__RoundTripsKindAndNames(t *testing.T) {
	payload := WatchEventPayload(WatchInvalidate, []string{"/root/skills/a", "/root/skills/b"})
	kind, names, err := DecodeWatchEvent(payload)
	if err != nil {
		t.Fatal(err)
	}
	if kind != WatchInvalidate || len(names) != 2 || names[0] != "/root/skills/a" {
		t.Fatalf("event = %d %v", kind, names)
	}
	kind, names, err = DecodeWatchEvent(WatchEventPayload(WatchFailure, nil))
	if err != nil || kind != WatchFailure || len(names) != 0 {
		t.Fatalf("failure event = %d %v %v", kind, names, err)
	}
}

func TestDecodeWatchPayloads__RejectMalformedInput(t *testing.T) {
	huge := make([]byte, 8)
	huge[0], huge[1], huge[2], huge[3] = 0x7f, 0xff, 0xff, 0xff
	for name, payload := range map[string][]byte{
		"empty":         nil,
		"truncated":     {0, 0, 0, 1, 0, 0, 0, 5, 'a'},
		"huge count":    huge,
		"trailing data": append(WatchPayload([]string{"/a"}), 0xff),
	} {
		if _, err := DecodeWatch(payload); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	hugeEvent := []byte{0, 0x7f, 0xff, 0xff, 0xff}
	for name, payload := range map[string][]byte{
		"empty":         nil,
		"huge count":    hugeEvent,
		"trailing data": append(WatchEventPayload(WatchInvalidate, []string{"/a"}), 0xff),
	} {
		if _, _, err := DecodeWatchEvent(payload); err == nil {
			t.Errorf("%s: accepted malformed payload", name)
		}
	}
}
