@echo off
rem Runs Networkografo from its virtual environment, without activating it.
rem Works even when PowerShell blocks scripts (execution policy): use  .\nwg ...
"%~dp0.venv\Scripts\nwg.exe" %*
