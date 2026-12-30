"""Entry point of AppInsights.exe."""
import sys

from appinsights.app import main

sys.exit(main(sys.argv[1:]))
