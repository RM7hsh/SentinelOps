variable "proxmox_endpoint" {
  type    = string
  default = "https://pve.lab.example:8006/"
}

variable "proxmox_api_token" {
  type      = string
  sensitive = true
}

variable "proxmox_node" {
  type    = string
  default = "server5"
}

variable "vm_id" {
  type    = number
  default = 9108
}

variable "vm_name" {
  type    = string
  default = "sentinel-01"
}

variable "template_id" {
  type    = number
  default = 6993
}

variable "cores" {
  type    = number
  default = 2
}

variable "memory_mb" {
  type    = number
  default = 4096
}

variable "disk_gb" {
  type    = number
  default = 24
}

variable "datastore_id" {
  type    = string
  default = "local-lvm"
}

variable "bridge" {
  type    = string
  default = "vmbr0"
}

variable "vlan_id" {
  type    = number
  default = 777
}

variable "ip_cidr" {
  type    = string
  default = "192.168.77.248/24"
}

variable "gateway" {
  type    = string
  default = "192.168.77.1"
}

variable "dns_servers" {
  type    = list(string)
  default = ["192.168.77.236", "192.168.77.7"]
}

variable "search_domain" {
  type    = string
  default = "lab.rm.se"
}

variable "ssh_user" {
  type    = string
  default = "user"
}

variable "ssh_public_keys" {
  type = list(string)
}
