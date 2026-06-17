variable "aws_region" {
  description = "Región AWS"
  type        = string
  default     = "us-east-1"
}

variable "aws_profile" {
  description = "Perfil AWS local"
  type        = string
  default     = "devops"
}

variable "authorizer_mode" {
  description = "Que handler protege el API: 'vulnerable' o 'secure'"
  type        = string
  default     = "vulnerable"

  validation {
    condition     = contains(["vulnerable", "secure"], var.authorizer_mode)
    error_message = "authorizer_mode debe ser 'vulnerable' o 'secure'."
  }
}

variable "jwt_secret" {
  description = "Secreto HMAC del lab"
  type        = string
  default     = "A7F4D92E8C1B6F35E0D7A94C2F8B51D3C6E9F0A2B4D8E1C7F5A9D3B6E2C8F1A4"
}

variable "max_fails" {
  description = "Intentos fallidos antes de bloquear la cuenta (modo secure)"
  type        = number
  default     = 5
}

variable "lockout_seconds" {
  description = "Duracion del bloqueo temporal en segundos (modo secure)"
  type        = number
  default     = 300
}
