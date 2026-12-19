@echo off
REM PoT v7.1 - charge generee depuis le PC (devices hors de la VM).
REM Lancer APRES que vm_phase2.sh affiche "Lance maintenant run_pc_load.bat".
setlocal
set POT_BROKER=<IP-of-the-testbed>
set RUN=%RANDOM%
cd /d "%~dp0"
if not exist load_test.py (
  echo ERREUR : load_test.py introuvable a cote de ce fichier.
  echo Decompresse d'abord pot_pc.zip ^(clic droit, Extraire tout^).
  goto :err
)
set PY=python
where python >nul 2>&1 || set PY=py
%PY% --version || (echo ERREUR : Python introuvable. Installer Python 3 depuis python.org en cochant "Add to PATH". & goto :err)

echo == Verification du broker EMQX sur %POT_BROKER%:1883
%PY% -c "import socket; socket.create_connection(('%POT_BROKER%',1883),3); print('broker joignable')" || goto :err
%PY% -m pip install --quiet --user "paho-mqtt==2.1.0" cryptography || goto :err

for %%K in (5 10 25 50) do (
  echo == Charge %%K devices
  %PY% load_test.py --devices %%K --sessions 5 --warmup 2 --procs %NUMBER_OF_PROCESSORS% --tag PC%%K-%RUN% --out pc_load_%%K.csv
  timeout /t 5 /nobreak >nul
)
echo == Termine. Fichiers : pc_load_5.csv pc_load_10.csv pc_load_25.csv pc_load_50.csv
pause
goto :eof
:err
echo ECHEC - voir le message ci-dessus.
pause
exit /b 1
