"""Compatibility entry point for scheduled reviews."""
import sys
import review_batch

if __name__ == "__main__":
    review_batch.cli()

def __getattr__(name):
    # File-based loaders may keep the wrapper created before exec_module().
    return getattr(review_batch, name)


sys.modules[__name__] = review_batch
