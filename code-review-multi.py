"""Compatibility entry point for legacy manual reviews."""
import sys
import review_core

if __name__ == "__main__":
    sys.exit(review_core.main())

sys.modules[__name__] = review_core
