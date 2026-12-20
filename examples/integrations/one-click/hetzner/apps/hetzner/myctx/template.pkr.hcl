packer {
  required_plugins {
    hcloud = {
      source  = "github.com/hetznercloud/hcloud"
      version = "~> 1.5"
    }
  }
}

variable "snapshot_name" {
  type = string
}

variable "hcloud_token" {
  type      = string
  default   = env("HCLOUD_TOKEN")
  sensitive = true
}

variable "hcloud_server_type" {
  type    = string
  default = env("HCLOUD_SERVER_TYPE")
}

variable "hcloud_server_location" {
  type    = string
  default = env("HCLOUD_SERVER_LOCATION")
}

variable "ref" {
  type    = string
  default = "main"
}

source "hcloud" "myctx" {
  token         = var.hcloud_token
  server_type   = var.hcloud_server_type
  location      = var.hcloud_server_location
  image         = "ubuntu-24.04"
  snapshot_name = var.snapshot_name
  ssh_username  = "root"
}

build {
  sources = ["source.hcloud.myctx"]
  provisioner "shell" {
    environment_vars = ["MYCTX_REF=${var.ref}"]
    script           = "${path.root}/scripts/install.sh"
  }
}
