"""Compatibility entry point for scheduled reviews."""
import sys
import review_batch

if __name__ == "__main__":
    review_batch.cli()

sys.modules[__name__] = review_batch
