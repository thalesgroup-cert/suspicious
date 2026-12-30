import json
from pathlib import Path

from django.core.management.base import BaseCommand, CommandError

from connectors.contrib.case_assistant import evaluation
from connectors.registry import registry


class Command(BaseCommand):
    help = "Ask the case assistant its fixed set of questions and score the answers."

    def add_arguments(self, parser):
        parser.add_argument("--model", help="use this model in place of the configured one")
        parser.add_argument("--provider", choices=["ollama", "openai_compatible"])
        parser.add_argument("--url", help="model server address for this run")
        parser.add_argument("--only", action="append", help="case id; repeatable")
        parser.add_argument("--out", help="write the results to this JSON file")
        parser.add_argument("--baseline", help="results file to compare with")

    def handle(self, *args, **options):
        config = dict(registry.instantiate("case_assistant").config or {})
        provider = options["provider"] or str(config.get("provider") or "ollama")
        config["provider"] = provider
        if options["model"]:
            config[f"{provider}_model"] = options["model"]
        if options["url"]:
            config["ollama_url" if provider == "ollama" else "openai_compatible_base_url"] = options["url"]

        cases = evaluation.load_cases()
        if options["only"]:
            cases = [c for c in cases if c["id"] in options["only"]]
        if not cases:
            raise CommandError("no case matches --only")

        results = {}
        for case_id, result in evaluation.run(config, cases):
            results[case_id] = result
            self.stdout.write(f"{'PASS' if result['passed'] else 'FAIL'} {case_id} ({result['seconds']}s)")
            if not result["passed"]:
                self.stdout.write(f"     {'; '.join(result['reasons'])}\n     {result['answer'][:400]}")

        passed = sum(r["passed"] for r in results.values())
        self.stdout.write(f"{config.get(f'{provider}_model') or 'default model'}: {passed}/{len(results)} passed")
        if options["baseline"]:
            before = json.loads(Path(options["baseline"]).read_text())["results"]
            shared = [i for i in results if i in before]
            for label, was, now in (("newly failing", True, False), ("newly passing", False, True)):
                changed = [i for i in shared if before[i]["passed"] is was and results[i]["passed"] is now]
                if changed:
                    self.stdout.write(f"{label}: {', '.join(changed)}")
        if options["out"]:
            Path(options["out"]).write_text(json.dumps({"config_model": config.get(f"{provider}_model"),
                                                        "results": results}, indent=1))
