package main

import (
	"testing"

	"github.com/eduvhc/terraform-provider-asus/internal/router"
)

func TestAReservationWithoutANameStillAppearsSoThatAPlanRemovesIt(t *testing.T) {
	model := modelOf([]router.Reservation{{MAC: "AA:BB:CC:DD:EE:FF", IP: "192.168.1.101"}})
	if model.Reservations["unnamed-aabbccddeeff"].IP.ValueString() != "192.168.1.101" {
		t.Fatalf("got %v", model.Reservations)
	}
}
