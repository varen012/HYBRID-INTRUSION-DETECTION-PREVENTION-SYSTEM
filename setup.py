from setuptools import setup, find_packages

setup(
    name="netshield-ids",
    version="0.1.0",
    description="A Hybrid Intrusion Detection & Prevention System.",
    author="NetShield Team",
    packages=find_packages(),
    install_requires=[
        "scapy",
        "pyshark",
        "pandas",
        "websockets",
        "jinja2",
        "fpdf2",
        "matplotlib",
        "seaborn",
        "pyyaml",
        "numpy"
    ],
    entry_points={
        "console_scripts": [
            "netshield=netshield_ids.main:main",
        ],
    },
)