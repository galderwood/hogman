package main

import (
	"reflect"
	"testing"
)

func TestJoinSummaryURLLines(t *testing.T) {
	t.Parallel()

	withDash := joinSummaryURLLines("https://home.demo.pens.example.com", "https://admin-k7m3x5p2q4w6.pens.example.com/")
	wantWithDash := []string{
		"  Home: https://home.demo.pens.example.com",
		"  Dashboard: https://admin-k7m3x5p2q4w6.pens.example.com/",
	}
	if !reflect.DeepEqual(withDash, wantWithDash) {
		t.Fatalf("joinSummaryURLLines(with dashboard) = %#v, want %#v", withDash, wantWithDash)
	}

	withoutDash := joinSummaryURLLines("https://home.demo.pens.example.com", "")
	wantWithoutDash := []string{
		"  Home: https://home.demo.pens.example.com",
	}
	if !reflect.DeepEqual(withoutDash, wantWithoutDash) {
		t.Fatalf("joinSummaryURLLines(empty dashboard) = %#v, want %#v", withoutDash, wantWithoutDash)
	}
}
