"""
Deep Learning Model Training - LSTM for URL Character Analysis
"""

import os
import pickle
import json
import random
import numpy as np
from typing import List, Tuple
from pathlib import Path

import torch
import torch.nn as nn
from torch.utils.data import Dataset, DataLoader
from sklearn.model_selection import train_test_split

import sys

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from backend.app.services.deep_learning import (
    CharacterEncoder,
    URLClassifierLSTM,
    URLDataset,
)


def generate_training_urls(n_samples: int = 20000) -> Tuple[List[str], List[int]]:
    """Generate training data for LSTM model"""

    legitimate_patterns = [
        "https://www.google.com/search?q={}",
        "https://github.com/{}/repo",
        "https://stackoverflow.com/questions/{}",
        "https://www.wikipedia.org/wiki/{}",
        "https://api.github.com/users/{}/repos",
        "https://www.microsoft.com/{}/overview",
        "https://www.apple.com/{}/",
        "https://www.amazon.com/s?k={}",
        "https://www.linkedin.com/in/{}",
        "https://www.facebook.com/{}/",
        "https://www.netflix.com/browse/{}",
        "https://www.dropbox.com/{}/",
        "https://www.spotify.com/{}/",
    ]

    phishing_patterns = [
        "http://{}.tk/fake-login/",
        "http://{}.xyz/secure/signin",
        "http://{}.top/verify-account/",
        "http://{}.work/login.php",
        "http://{}.click/paypal-secure",
        "http://login-{}.com/secure",
        "http://{}-verify.net/account",
        "http://www.{}-security.org",
        "http://{}.ga/suspicious-login",
        "http://amazon-{}.com/update",
        "http://google-{}.net/docs",
    ]

    words = [
        "account",
        "login",
        "secure",
        "verify",
        "update",
        "password",
        "reset",
        "confirm",
        "banking",
        "payment",
        "credential",
        "authenticate",
        "suspend",
        "alert",
        "urgent",
    ]

    brands = [
        "google",
        "facebook",
        "amazon",
        "apple",
        "microsoft",
        "paypal",
        "netflix",
        "bank",
        "linkedin",
        "twitter",
        "instagram",
        "dropbox",
        "adobe",
        "ebay",
        "spotify",
    ]

    urls = []
    labels = []

    for _ in range(n_samples // 2):
        pattern = random.choice(legitimate_patterns)
        word = random.choice(words + brands)
        url = pattern.format(word)
        urls.append(url)
        labels.append(0)

    for _ in range(n_samples // 2):
        pattern = random.choice(phishing_patterns)
        brand = random.choice(brands)

        variations = [
            brand,
            brand + str(random.randint(0, 9)),
            brand.replace("o", "0").replace("i", "1").replace("e", "3"),
            brand[:3] + str(random.randint(100, 999)),
            brand + "-login",
        ]

        phishing_brand = random.choice(variations)
        url = pattern.format(phishing_brand)
        urls.append(url)
        labels.append(1)

    combined = list(zip(urls, labels))
    random.shuffle(combined)
    urls, labels = zip(*combined)

    return list(urls), list(labels)


def train_lstm_model(
    output_path: str = "backend/model/url_lstm_model.pt",
    epochs: int = 20,
    batch_size: int = 128,
    learning_rate: float = 0.001,
):
    """Train LSTM model for URL classification"""

    print("=" * 60)
    print("LSTM URL Classification Training")
    print("=" * 60)

    print("\nGenerating training data...")
    urls, labels = generate_training_urls(30000)

    print(f"Generated {len(urls)} URLs")
    print(f"Phishing: {sum(labels)}, Legitimate: {len(labels) - sum(labels)}")

    encoder = CharacterEncoder()
    print(f"Vocabulary size: {encoder.vocab_size}")

    max_length = 200

    X_train, X_test, y_train, y_test = train_test_split(
        urls, labels, test_size=0.2, random_state=42, stratify=labels
    )

    train_dataset = URLDataset(X_train, y_train, encoder, max_length)
    test_dataset = URLDataset(X_test, y_test, encoder, max_length)

    train_loader = DataLoader(train_dataset, batch_size=batch_size, shuffle=True)
    test_loader = DataLoader(test_dataset, batch_size=batch_size)

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    print(f"\nUsing device: {device}")

    model = URLClassifierLSTM(
        vocab_size=encoder.vocab_size,
        embedding_dim=64,
        hidden_dim=128,
        num_layers=2,
        dropout=0.3,
    ).to(device)

    criterion = nn.BCELoss()
    optimizer = torch.optim.Adam(model.parameters(), lr=learning_rate)
    scheduler = torch.optim.lr_scheduler.ReduceLROnPlateau(optimizer, "min", patience=3)

    print("\nStarting training...")
    best_accuracy = 0

    for epoch in range(epochs):
        model.train()
        train_loss = 0
        train_correct = 0
        train_total = 0

        for batch_idx, (inputs, targets) in enumerate(train_loader):
            inputs, targets = inputs.to(device), targets.to(device)

            optimizer.zero_grad()
            outputs = model(inputs)
            loss = criterion(outputs, targets)
            loss.backward()
            optimizer.step()

            train_loss += loss.item()
            train_correct += ((outputs > 0.5) == targets).sum().item()
            train_total += targets.size(0)

        model.eval()
        test_loss = 0
        test_correct = 0
        test_total = 0

        with torch.no_grad():
            for inputs, targets in test_loader:
                inputs, targets = inputs.to(device), targets.to(device)
                outputs = model(inputs)
                loss = criterion(outputs, targets)

                test_loss += loss.item()
                test_correct += ((outputs > 0.5) == targets).sum().item()
                test_total += targets.size(0)

        train_acc = train_correct / train_total
        test_acc = test_correct / test_total

        scheduler.step(test_loss)

        if test_acc > best_accuracy:
            best_accuracy = test_acc

        print(
            f"Epoch {epoch + 1}/{epochs} | "
            f"Train Loss: {train_loss / len(train_loader):.4f} | "
            f"Train Acc: {train_acc:.4f} | "
            f"Test Acc: {test_acc:.4f}"
        )

    print(f"\nBest test accuracy: {best_accuracy:.4f}")

    Path(output_path).parent.mkdir(parents=True, exist_ok=True)

    torch.save(
        {
            "model_state": model.state_dict(),
            "encoder": encoder,
            "config": {
                "vocab_size": encoder.vocab_size,
                "embedding_dim": 64,
                "hidden_dim": 128,
                "num_layers": 2,
                "max_length": max_length,
                "accuracy": best_accuracy,
            },
        },
        output_path,
    )

    print(f"\nModel saved to {output_path}")

    return model, best_accuracy


if __name__ == "__main__":
    train_lstm_model()
