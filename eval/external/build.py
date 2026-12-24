"""Fill the presidio-research templates (MIT licence) with fake values.

Needs `pip install faker`. The output is already committed as sentences.jsonl.
"""
import json
import re
from pathlib import Path

from faker import Faker

HERE = Path(__file__).resolve().parent
PER_TEMPLATE = 5
METHOD = {"person": "name", "organization": "company", "credit_card_number": "credit_card_number", "ip_address": "ipv4", "date_time": "date",
          "nationality": "country", "nation_woman": "country", "nation_plural": "country", "us_driver_license": "license_plate",
          "secondary_address": "secondary_address", "state_abbr": "state_abbr"}


def main() -> None:
    fake = Faker("en_US")
    Faker.seed(20261224)
    lines = (HERE / "presidio_research_templates.txt").read_text(encoding="utf-8", errors="replace").splitlines()
    with (HERE / "sentences.jsonl").open("w", encoding="utf-8", newline="\n") as fh:
        for ti, line in enumerate(x for x in lines if x.strip()):
            for _ in range(PER_TEMPLATE if "{{" in line else 1):
                spans = []

                def fill(m):
                    name = m.group(1).strip()
                    fn = getattr(fake, METHOD.get(name, name), None)
                    val = str(fn()) if fn else (str(fake.random_int(18, 90)) if name == "age" else name)
                    val = val.replace("\n", ", ")
                    spans.append({"type": name, "value": val})
                    return val
                text = re.sub(r"{{\s*([^}]+)}}", fill, line.replace("\\n", "\n"))
                fh.write(json.dumps({"template": ti, "text": text, "spans": spans}, ensure_ascii=False) + "\n")


if __name__ == "__main__":
    main()
