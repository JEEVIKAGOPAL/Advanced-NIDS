from detection import clean_features

def extract_numeric_features(df, target=None):
    """Return cleaned numeric flow features; target is excluded from model inputs."""
    return clean_features(df, target)
