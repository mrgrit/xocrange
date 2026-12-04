#!/bin/sh
# The SSH client asks this program for the lab account's password (SSH_ASKPASS). The password is read from the
# configuration volume and never appears in a command line or in the environment.
exec cat /run/xoc-terminal/password
