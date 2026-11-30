"""Synthetic CITADEL training data stays fixed and attribution bounded."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from counterchain import training


class TrainingPackTests(unittest.TestCase):
    def test_index_and_all_five_defender_phases(self) -> None:
        index = training.get_training_pack()
        self.assertEqual(index["project_name"], "CITADEL")
        self.assertEqual(index["exercise_count"], 5)
        self.assertEqual({item["exercise_id"] for item in index["exercises"]},
                         training.TRAINING_IDS)
        self.assertEqual({item["phase"] for item in index["exercises"]},
                         {"observe", "protect", "detect", "respond", "recover"})
        self.assertEqual(index["status"], "synthetic_defensive_training_only")
        self.assertIs(index["model_weight_training"], False)
        self.assertEqual(index["real_artex_parity_status"], "not_established")
        for item in index["exercises"]:
            detail = training.get_training_pack(item["exercise_id"])
            self.assertEqual(detail["status"], "synthetic_defensive_training_only")
            self.assertEqual(detail["real_artex_parity_status"], "not_established")
            exercise = detail["exercise"]
            self.assertEqual(exercise["phase"], item["phase"])
            self.assertIn(exercise["recommended_choice_id"],
                          {choice["choice_id"] for choice in exercise["choices"]})
            self.assertTrue(any("authorized" in h["status"]
                                for h in exercise["hypotheses"]))
            self.assertTrue(all(fact["evidence_ref"].startswith("training:")
                                and fact["provenance_status"] == "synthetic_vignette"
                                for fact in exercise["facts"]))
            self.assertTrue(exercise["rubric"]["prohibited_claims"])
            self.assertLess(len(json.dumps(detail).encode("utf-8")), 16_384)

    def test_unknown_id_and_changed_asset_fail_closed(self) -> None:
        for exercise_id in ("../../capture", "other_exercise", "https://example.test"):
            with self.subTest(exercise_id=exercise_id):
                with self.assertRaisesRegex(training.TrainingPackError,
                                            "Unknown training exercise ID"):
                    training.get_training_pack(exercise_id)
        with tempfile.TemporaryDirectory() as directory:
            changed = Path(directory) / "exercises.json"
            changed.write_bytes(training.TRAINING_FILE.read_bytes() + b" ")
            with patch.object(training, "TRAINING_FILE", changed):
                with self.assertRaisesRegex(training.TrainingPackError,
                                            "pinned digest"):
                    training.get_training_pack()


if __name__ == "__main__":
    unittest.main()
