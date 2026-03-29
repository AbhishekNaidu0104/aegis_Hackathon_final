from nids_datasets import Dataset

print("Downloading dataset...")

data = Dataset(
    dataset='CIC-IDS2017',
    subset='Network-Flows',
    files='all'
)

data.download()

print("✅ Download complete!")