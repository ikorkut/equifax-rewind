def rule_signature(request):
    if "%{" in request["content_type"] or "${" in request["content_type"]:
        return "HIGH"
    return None


def rule_length(request):
    if len(request["content_type"]) > 100:
        return "MEDIUM"
    return None

def rule_shell(process):
    if  process["initiator"] == "java" and process["name"] in ["bash", "sh"]:
        return "CRITICAL"
    return None