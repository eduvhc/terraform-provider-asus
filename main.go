package main

import (
	"context"
	"log"

	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
)

const address = "registry.terraform.io/eduvhc/asus"

func main() {
	err := providerserver.Serve(context.Background(), func() provider.Provider { return &asusProvider{} },
		providerserver.ServeOpts{Address: address})
	if err != nil {
		log.Fatal(err)
	}
}
