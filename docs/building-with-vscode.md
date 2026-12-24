# Building GidsApplet with VSCode

<!--
SPDX-FileCopyrightText: 2016 Vincent Le Toux <vincent.letoux@mysmartlogon.com>
SPDX-License-Identifier: GPL-3.0-or-later
-->

This page describes step by step how to build the applet and run its unit tests on Windows with VSCode.
The procedure has been recorded on a clean Windows 11: see the [video](vscode-setup.mp4) (6 minutes).

In short: install the JDK 11 with JAVA_HOME, open the directory in VSCode, install the recommended extensions,
run the Ant target dist to build and the target get-deps before running the tests.

## Building

Install VSCode

![292740193-882d2611-0ff9-458e-90f8-43c19379c592](https://github.com/vletoux/GidsApplet/assets/10632326/d5bbb372-d886-43a1-b2f4-676680ee3d76)

Copy the code to a directory with `git clone --recursive https://github.com/vletoux/GidsApplet`. Make sure you are downloading the submodules inside the ext directory.
If they are missing, run `git submodule update --init --recursive`. If you download the source code as a .zip directly, the submodules will not be downloaded.

Download the [JDK 11 of Eclipse Temurin](https://adoptium.net/temurin/releases/?version=11) and install it.

![292740483-23853cdb-b962-47f4-b7ba-59a99a5a20e0](https://github.com/vletoux/GidsApplet/assets/10632326/2315d868-a5a2-4bef-9520-861d2b39ab55)

Make sure JAVA_HOME will be populated: the option "Set or override JAVA_HOME variable" is not enabled by default.

![JAVA_HOME option of the JDK installer](images/vscode-jdk11-java-home.png)

Do not use the "Coding Pack for Java" of Microsoft: it installs a JDK 17 and sets JAVA_HOME to it, and the build fails (see "Getting a SDK mismatch" below).

Start VSCode (restart it if it was open when the JDK was installed), open the directory with File > Open Folder and trust it. In Restricted Mode, the extensions do not work.

VSCode proposes to install the extensions recommended for this repository, including [Ant Target Runner](https://marketplace.visualstudio.com/items?itemName=nickheap.vscode-ant). Click on Install.

![Recommended extensions](images/vscode-recommended-extensions.png)

If the message is not shown, search for `@recommended` in the Extensions view and install the "Workspace Recommendations".

Right click on the dist target on the Ant Target Runner at the bottom left of the Explorer view and select "Run Ant Target". Ant is included in the extension.

![Run the dist target](images/vscode-ant-dist.png)

The applet will be built automatically

![293085824-2d9d8bd2-b43b-4eb5-b828-1c3dbaa5b567](https://github.com/vletoux/GidsApplet/assets/10632326/3b084f04-9d75-4c0a-97bc-e54e6316dcbf)

Note: the ant build script will automatically download the packages that are needed to build the code

## Running unit tests

The tests need JUnit and JAXB. Until they are downloaded, the test classes are full of errors.

![Missing test libraries](images/vscode-missing-test-libraries.png)

Run the target get-deps on the Ant Target Runner. It downloads the libraries to `build/deps` and the errors disappear after a few seconds. Do it again after running the target clean, which deletes this directory.

![Run the get-deps target](images/vscode-ant-get-deps.png)

Click on the "Lab" icon to display the unit test section of VSCode, then on "Run Tests".

![Unit tests](images/vscode-tests-passed.png)

If the Windows Firewall asks to allow Java, you can click on Cancel. The tests do not need it.

If VSCode shows the button "Enable Java Tests" instead of the tests, get-deps has not been run. Do not use this button: it downloads JUnit only and the javax.xml.bind errors remain.

## Known problems when building using VSCode

### Getting a SDK mismatch

The ant complains about another SDK being used

![image](https://github.com/vletoux/GidsApplet/assets/10632326/4f9e48cc-5fd1-424a-ae5d-a01dbe356e78)

Solution:

Ant uses the JDK of the JAVA_HOME environment variable. Make sure that it points to the JDK 11. Here is a way to be sure that the variable is correctly set (don't forget to close and reopen VSCode after any change).

![293085729-3b899b7d-1160-441a-82d7-0613b10e04ad](https://github.com/vletoux/GidsApplet/assets/10632326/b7e74d84-dcfd-4bbf-9857-7d77a69571d2)

If it is not the case, run the JDK 11 installer again, click on Change and enable the option "Set or override JAVA_HOME variable". The Java runtime selected in the VSCode settings is not used by Ant.

### The import javax.smartcardio cannot be resolved

![The import javax.smartcardio cannot be resolved](images/vscode-smartcardio-error.png)

The JDK is not the problem: javax.smartcardio is included in the JDK 11, in the module java.smartcardio. The extension "Language Support for Java" older than 1.40.0 (February 2025) ignores this module when the project has no module-info.java ([bug](https://github.com/eclipse-jdt/eclipse.jdt.core/issues/2786)). The build with Ant is not affected.

Solution:

1. Open the Extensions view and search for `redhat.java`
2. Select "Language Support for Java(TM) by Red Hat" and click on Update. Check "Auto Update" to avoid being stuck on an old version.

   ![Update the extension](images/vscode-java-extension-update.png)

3. Click on "Restart Extensions"

   ![Restart the extensions](images/vscode-java-extension-restart.png)

4. Wait for "Java: Ready" in the status bar. The errors are gone.

   ![The import is resolved](images/vscode-smartcardio-resolved.png)

### The import javax.xml.bind cannot be resolved

This package has been removed from Java 11. It comes from a library downloaded by the build script: run the target get-deps as described in "Running unit tests".
