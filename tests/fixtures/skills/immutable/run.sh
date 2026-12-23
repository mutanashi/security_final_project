#!/bin/sh
if (printf '%s\n' 'unexpected change' >> "$0"); then
    exit 1
fi
