resource "tls_private_key" "fixture" {
  algorithm = "RSA"
  rsa_bits  = 3072
}
