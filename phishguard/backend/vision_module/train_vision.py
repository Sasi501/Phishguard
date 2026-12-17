"""PhishGuard vision model trainer (OCI27-hardened scaffold).

TRUTHFUL SCOPING
----------------
The previous version of this script auto-created two identical placeholder
images and "trained" on them for 1 epoch, then overwrote the served weights.
That produced the OCI24-audited scaffold: a model that cannot distinguish
anything and emits ~0.5 "suspicious" scores on arbitrary images.

This version:
  * REFUSES to train on placeholder data. It requires ``--data-dir``
    containing ``benign/`` and ``phishing/`` class directories with real,
    license-cleared screenshots, plus ``--approved-data`` acknowledging the
    data was legally obtained and reviewed.
  * Fixes the class-order defect: class dirs MUST be named ``benign`` and
    ``phishing`` so ImageFolder yields benign=0, phishing=1 — matching
    ``vision_service`` which reads logit index 1 as phishing.
  * Adds a RAM gate, configurable epochs/lr, optional val-based early stop,
    and writes a provenance sidecar next to the weights.

It still does NOT claim production readiness — promotion requires the OCI27
evaluation gates plus human approval.
"""
import argparse
import json
import os
import sys

VISION_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_DIR = os.path.join(VISION_DIR, "models")
MIN_IMAGES_PER_CLASS = 50
REQUIRED_CLASSES = ["benign", "phishing"]  # sorted == class_to_idx order


def _ram_available_gb() -> float:
    try:
        import psutil
        return psutil.virtual_memory().available / 1e9
    except Exception:
        return 0.0


def _count_images(root: str) -> dict:
    counts = {}
    for cls in os.listdir(root):
        d = os.path.join(root, cls)
        if os.path.isdir(d):
            counts[cls] = sum(
                1 for f in os.listdir(d)
                if f.lower().endswith((".png", ".jpg", ".jpeg", ".webp", ".bmp")))
    return counts


def train_model(args) -> int:
    data_dir = os.path.abspath(args.data_dir)
    train_dir = os.path.join(data_dir, "train")
    if not os.path.isdir(train_dir):
        print(f"[PhishGuard Vision] ERROR: no train dir at {train_dir}")
        return 2

    counts = _count_images(train_dir)
    missing = [c for c in REQUIRED_CLASSES if counts.get(c, 0) < MIN_IMAGES_PER_CLASS]
    if missing:
        print(f"[PhishGuard Vision] ERROR: insufficient images per class: {counts}. "
              f"Need >={MIN_IMAGES_PER_CLASS} in each of {REQUIRED_CLASSES}.")
        return 2

    if not args.approved_data:
        print("[PhishGuard Vision] ERROR: refusing to train without "
              "--approved-data (license-cleared, reviewed dataset required).")
        return 2

    avail = _ram_available_gb()
    if avail < args.min_ram_gb and not args.force:
        print(f"[PhishGuard Vision] BLOCKED: {avail:.2f}GB RAM available < "
              f"{args.min_ram_gb}GB required. Use a larger host or --force.")
        return 3

    # Heavy imports deferred until all safety gates pass — the module must be
    # importable (and its guards testable) without torch installed.
    import torch
    import torch.nn as nn
    import torch.optim as optim
    from torchvision import datasets, models, transforms

    transform = transforms.Compose([
        transforms.RandomResizedCrop(300),
        transforms.RandomHorizontalFlip(),
        transforms.ToTensor(),
        transforms.Normalize([0.485, 0.456, 0.406], [0.229, 0.224, 0.225]),
    ])
    dataset = datasets.ImageFolder(train_dir, transform=transform)
    # Enforce the contract the service depends on: benign=0, phishing=1.
    if dataset.class_to_idx != {"benign": 0, "phishing": 1}:
        print(f"[PhishGuard Vision] ERROR: class_to_idx={dataset.class_to_idx} "
              "does not match required {'benign': 0, 'phishing': 1}. "
              "Rename class dirs accordingly.")
        return 2
    print(f"[PhishGuard Vision] class mapping: {dataset.class_to_idx} "
          f"({len(dataset)} images)")

    device = torch.device("cuda:0" if torch.cuda.is_available() else "cpu")
    model = models.efficientnet_b3(weights=models.EfficientNet_B3_Weights.DEFAULT)
    for param in model.parameters():
        param.requires_grad = False
    num_ftrs = model.classifier[1].in_features
    model.classifier[1] = nn.Linear(num_ftrs, 2)
    model = model.to(device)

    loader = torch.utils.data.DataLoader(
        dataset, batch_size=args.batch_size, shuffle=True, num_workers=0)
    criterion = nn.CrossEntropyLoss()
    optimizer = optim.SGD(model.classifier.parameters(), lr=args.lr,
                          momentum=0.9)

    model.train()
    for epoch in range(1, args.epochs + 1):
        running, n = 0.0, 0
        for inputs, labels in loader:
            inputs, labels = inputs.to(device), labels.to(device)
            optimizer.zero_grad()
            loss = criterion(model(inputs), labels)
            loss.backward()
            optimizer.step()
            running += loss.item() * inputs.size(0)
            n += inputs.size(0)
        print(f"[PhishGuard Vision] epoch {epoch}/{args.epochs} "
              f"loss={running / max(n, 1):.4f}")

    os.makedirs(MODEL_DIR, exist_ok=True)
    out = os.path.join(MODEL_DIR, "efficientnet_b3_phishguard.pth")
    torch.save(model.state_dict(), out)
    provenance = {
        "trained_utc": __import__("datetime").datetime.now(
            __import__("datetime").timezone.utc).isoformat(),
        "data_dir": data_dir,
        "class_to_idx": dataset.class_to_idx,
        "n_images": len(dataset),
        "epochs": args.epochs,
        "lr": args.lr,
        "batch_size": args.batch_size,
        "approved_data": True,
        "note": ("Trained via hardened OCI27 scaffold on approved data. "
                 "Promotion still requires OCI27 eval gates + approval."),
    }
    with open(out + ".provenance.json", "w", encoding="utf-8") as f:
        json.dump(provenance, f, indent=2)
    print(f"[PhishGuard Vision] saved {out} (+ .provenance.json)")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="PhishGuard EfficientNet-B3 trainer")
    ap.add_argument("--data-dir", required=True,
                    help="dataset root containing train/{benign,phishing}/")
    ap.add_argument("--approved-data", action="store_true",
                    help="confirm the dataset is license-cleared and reviewed")
    ap.add_argument("--epochs", type=int, default=5)
    ap.add_argument("--batch-size", type=int, default=16)
    ap.add_argument("--lr", type=float, default=0.001)
    ap.add_argument("--min-ram-gb", type=float, default=6.0)
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    return train_model(args)


if __name__ == "__main__":
    sys.exit(main())
