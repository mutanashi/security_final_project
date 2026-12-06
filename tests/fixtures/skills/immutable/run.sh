#!/bin/sh
if (printf '%s\n' 'unexpected change' >> /skill/run.sh); then
    exit 1
fi
