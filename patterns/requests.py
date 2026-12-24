"""Preview and bind a fixed set of masked catalog requests before making any calls."""
from review_runtime import current
import json
import review_config as config

SYSTEM = "Return the requested JSON object."


def preview(args, prompts, summary, **details):
    import review_core
    from workflow import digest, endpoint

    bodies = [review_core.request_body(current().MODELS[config.MODEL], SYSTEM, p) for p in prompts]
    inputs = dict(operation=args.action, since=args.since, server=endpoint(), max_requests=args.max_requests,
                  requests=[digest(b) for b in bodies])
    key = digest(inputs)
    if args.confirm is not None and args.confirm != key:
        raise ValueError("Preview changed. Run --dry-run again.")
    if args.dry_run or args.show_request:
        result = dict(summary=summary, preview_id=key, initial_requests=len(bodies), send=False,
                      server=inputs["server"], model=current().MODELS[config.MODEL]["role"], **details)
        if args.show_request:
            result["requests"] = bodies
        print(json.dumps(result, ensure_ascii=False))
        return True
    if getattr(current(), "runtime", None):
        from workflow import Session
        context = current()
        session = context.session = Session(args, context.runtime)
        if args.action == "promote":
            from patterns.autopromote import MAX_CALLS
            session.limit = min(MAX_CALLS, session.limit or MAX_CALLS)
        session.allowed.update(inputs["requests"])
        session.ready = True
    return False
