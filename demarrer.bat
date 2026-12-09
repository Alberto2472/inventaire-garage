@echo off
rem Demarre le serveur d'inventaire et le relance s'il s'arrete (ou apres une mise a jour).
rem
rem 1) UPDATE_KEY : la cle secrete qui protege le bouton "Mettre a jour" du site.
rem    Remplace CHANGE-MOI par une phrase de 20 caracteres ou plus (lettres, chiffres, - et _ seulement).
rem    Ce n'est PAS un mot de passe d'acces au site : le site est ouvert a tous.
rem 2) UPDATE_REPO : le depot GitHub qui contient les mises a jour, sous la forme pseudo/inventaire-garage
rem 3) Si Node.js n'est pas dans C:\Program Files\nodejs\, corrige la ligne "node.exe" plus bas.
cd /d "%~dp0"
set UPDATE_KEY=CHANGE-MOI
set UPDATE_REPO=ton-pseudo-github/inventaire-garage
set APP_PASSWORD=
set APP_USER=garage
set HOST=127.0.0.1
set PORT=3000
set SUPERVISED=1
if "%UPDATE_KEY%"=="CHANGE-MOI" goto pasdecle
:boucle
"C:\Program Files\nodejs\node.exe" server.js >> journal.txt 2>&1
ping -n 6 127.0.0.1 >nul
goto boucle
:pasdecle
echo Ouvre demarrer.bat avec le Bloc-notes et remplace CHANGE-MOI par ta cle de mise a jour.
pause
