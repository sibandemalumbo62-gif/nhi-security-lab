resource "aws_iam_policy" "ai_agent_hardened" {
  name        = "ai-rag-agent-policy-hardened"
  description = "Least-privilege read-only policy for AI document assistant"
  policy      = file("least-privilege-agent-policy.json")
}
