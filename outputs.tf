output "api_url" {
  description = "URL base del API (rutas: POST /login, GET /accounts)"
  value       = aws_apigatewayv2_api.this.api_endpoint
}

output "authorizer_mode" {
  value = var.authorizer_mode
}
