# ------------------------------------------------------------------------------
# El paquete de la Lambda (lambda_src.zip) se construye FUERA de Terraform con
# build.ps1, que instala las dependencias (Flask + apig-wsgi) y comprime el
# codigo. Ejecuta '.\build.ps1' antes de 'terraform apply' cada vez que cambies
# src/ o requirements.txt. Terraform solo consume el zip ya construido.
# ------------------------------------------------------------------------------

# Rol IAM de la Lambda (solo logs a CloudWatch).
data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "lambda" {
  name               = "a07-lab-lambda-role"
  assume_role_policy = data.aws_iam_policy_document.assume.json
}

resource "aws_iam_role_policy_attachment" "logs" {
  role       = aws_iam_role.lambda.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

# Tabla para el estado temporal anti fuerza bruta: contador de fallos y bloqueo
# por usuario. TTL activado para que los items caduquen y se borren solos.
resource "aws_dynamodb_table" "auth_attempts" {
  name         = "a07-auth-attempts"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "username"

  attribute {
    name = "username"
    type = "S"
  }

  ttl {
    attribute_name = "ttl"
    enabled        = true
  }
}

# Permite a la Lambda leer/escribir el contador de intentos en DynamoDB.
resource "aws_iam_role_policy" "dynamo" {
  name = "a07-auth-attempts-rw"
  role = aws_iam_role.lambda.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "dynamodb:GetItem",
        "dynamodb:UpdateItem",
        "dynamodb:DeleteItem",
      ]
      Resource = aws_dynamodb_table.auth_attempts.arn
    }]
  })
}

# Una sola Lambda con la app Flask. Las rutas /login y /accounts viven dentro de
# Flask; el modo (vulnerable|secure) se elige apuntando el handler a app_<modo>.
resource "aws_lambda_function" "app" {
  function_name    = "a07-flask-app"
  role             = aws_iam_role.lambda.arn
  runtime          = "python3.12"
  handler          = "app_${var.authorizer_mode}.handler"
  filename         = "${path.module}/lambda_src.zip"
  source_code_hash = filebase64sha256("${path.module}/lambda_src.zip")
  timeout          = 10
  environment {
    variables = {
      JWT_SECRET      = var.jwt_secret
      ATTEMPTS_TABLE  = aws_dynamodb_table.auth_attempts.name
      MAX_FAILS       = tostring(var.max_fails)
      LOCKOUT_SECONDS = tostring(var.lockout_seconds)
    }
  }
}

# HTTP API (API Gateway v2). Hace de proxy: todo el routing lo resuelve Flask.
resource "aws_apigatewayv2_api" "this" {
  name          = "a07-lab-api"
  protocol_type = "HTTP"
}

resource "aws_apigatewayv2_integration" "app" {
  api_id                 = aws_apigatewayv2_api.this.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.app.invoke_arn
  integration_method     = "POST"
  payload_format_version = "2.0"
}

# Ruta catch-all: API Gateway entrega todo a la Lambda y Flask decide.
resource "aws_apigatewayv2_route" "default" {
  api_id    = aws_apigatewayv2_api.this.id
  route_key = "$default"
  target    = "integrations/${aws_apigatewayv2_integration.app.id}"
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.this.id
  name        = "$default"
  auto_deploy = true
}

# Permiso para que API Gateway invoque la Lambda.
resource "aws_lambda_permission" "app" {
  statement_id  = "AllowInvokeApp"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.app.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.this.execution_arn}/*/*"
}
