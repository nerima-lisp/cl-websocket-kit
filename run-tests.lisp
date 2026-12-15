(progn
  (require :asdf)
  (funcall (find-symbol "RUN-PROGRAM" "UIOP")
           (list "cl-weave" "run" "--load" "cl-websocket-kit.asd"
                 "cl-websocket-kit/test" "--reporter" "spec" "--max-workers" "1"
                 "--fail-with-no-tests" "--test-timeout-ms" "30000")
           :output t :error-output t))